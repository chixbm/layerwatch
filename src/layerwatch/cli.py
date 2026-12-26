"""Operator commands. Tenants are provisioned here, never over HTTP."""

import argparse
import json
import sys
import uuid
from pathlib import Path

from . import audit, auth, signing
from .config import get_settings
from .db import Database
from .util import MINUTE_US, now_us


def create_tenant(
    db: Database, name: str, pepper: str, scopes: list[str] | None = None, expires_in_days: int = 30
) -> tuple[str, str]:
    tenant_id = str(uuid.uuid4())
    with db.system_tx() as tx:
        tx.run(
            "INSERT INTO tenants (tenant_id, name, created_at) VALUES (:t, :n, :now)",
            t=tenant_id,
            n=name,
            now=now_us(),
        )
        _, key, _ = auth.create_key(
            tx, tenant_id, "first key", scopes or ["admin"], expires_in_days, "cli", pepper
        )
    with db.tenant_tx(tenant_id) as tx:
        audit.append(
            tx,
            actor="cli",
            action="tenant.create",
            endpoint="cli",
            ip="-",
            request_id=str(uuid.uuid4()),
            record_count=1,
        )
    return tenant_id, key


def main() -> int:
    parser = argparse.ArgumentParser(prog="layerwatch")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate", help="apply schema migrations")
    commands.add_parser("worker", help="run a correlation worker")
    commands.add_parser("worker-health", help="exit 0 if a worker reported in the last minute")
    commands.add_parser("generate-signing-key", help="print a new LW_SIGNING_KEY")
    tenant = commands.add_parser("create-tenant", help="create a tenant and print its first admin key once")
    tenant.add_argument("name")
    tenant.add_argument(
        "--console", action="store_true", help="a key that can use the whole dashboard, for 90 days"
    )
    begin = commands.add_parser("start", help="run everything on this computer, with a dashboard")
    begin.add_argument("--data", type=Path, default=Path("layerwatch-data"), help="data folder")
    begin.add_argument("--port", type=int, default=8000)
    begin.add_argument("--new-key", action="store_true", help="print a new sign-in key")
    begin.add_argument("--no-browser", action="store_true")
    for action in ("disable-tenant", "enable-tenant"):
        commands.add_parser(action, help="block or restore every key of a tenant").add_argument("tenant_id")
    bundle = commands.add_parser("verify-bundle", help="check an export's signature offline")
    bundle.add_argument("file", type=Path)
    bundle.add_argument("--public-key", required=True)
    args = parser.parse_args()

    if args.command == "generate-signing-key":
        print(signing.generate())
        return 0
    if args.command == "verify-bundle":
        ok = signing.verify_bundle(json.loads(args.file.read_text("utf-8")), args.public_key)
        print("signature valid" if ok else "SIGNATURE INVALID")
        return 0 if ok else 1

    if args.command == "start":
        from .quickstart import start

        return start(args.data, args.port, args.new_key, not args.no_browser)

    settings = get_settings()
    if args.command == "migrate":
        applied = Database(settings.migration_database_url or settings.database_url).migrate()
        print(f"applied: {', '.join(applied) or 'nothing to do'}")
        return 0
    db = Database(settings.database_url, settings.db_pool_size)
    if args.command == "create-tenant":
        scopes, days = (["admin", "ingest", "read"], 90) if args.console else (["admin"], 30)
        tenant_id, key = create_tenant(db, args.name, settings.key_pepper, scopes, days)
        print(
            json.dumps(
                {"tenant_id": tenant_id, "console_key" if args.console else "admin_key": key}, indent=2
            )
        )
        print(f"Store this key now; it cannot be shown again. It expires in {days} days.", file=sys.stderr)
    elif args.command in ("disable-tenant", "enable-tenant"):
        status = "disabled" if args.command == "disable-tenant" else "active"
        with db.system_tx() as tx:
            changed = tx.run(
                "UPDATE tenants SET status = :s WHERE tenant_id = :t", s=status, t=args.tenant_id
            )
        print(status if changed else "no such tenant")
        return 0 if changed else 1
    elif args.command == "worker-health":
        with db.system_tx() as tx:
            row = tx.one("SELECT MAX(beat_at) AS beat FROM worker_heartbeats")
        return 0 if row and row["beat"] and row["beat"] > now_us() - MINUTE_US else 1
    elif args.command == "worker":
        from prometheus_client import start_http_server

        from .detection.rulesets import get, get_account
        from .telemetry import configure_logging
        from .worker import Worker

        configure_logging()
        get(settings.rule_set_version)
        get_account(settings.account_rule_set_version)
        if problems := db.problems():
            print("; ".join(problems), file=sys.stderr)
            return 1
        if settings.worker_metrics_port:
            start_http_server(settings.worker_metrics_port)
        worker = Worker(db, settings)
        worker.install_signals()
        worker.run()
        db.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
