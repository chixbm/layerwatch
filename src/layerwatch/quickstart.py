"""`layerwatch start`: the whole service in one process, for one computer, with nothing to configure.

It listens on this computer only. Serving other people needs the Docker setup, which adds HTTPS and
PostgreSQL's own tenant isolation."""

import json
import logging
import os
import secrets
import socket
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn

from . import signing
from .api.app import create_app
from .auth import create_key
from .cli import create_tenant
from .config import Settings
from .db import Database
from .telemetry import configure_logging
from .worker import Worker

ALL_SCOPES = ["admin", "ingest", "read"]


class SetupProblem(Exception):
    pass


def prepare(folder: Path, new_key: bool = False) -> tuple[Settings, Database, str | None]:
    """Create or open the data folder. Returns a sign-in key on first use, or when asked for a new one."""
    folder.mkdir(parents=True, exist_ok=True)
    secrets_file, database_file = folder / "secrets.json", folder / "layerwatch.db"
    if not secrets_file.exists():
        if database_file.exists():
            raise SetupProblem(
                f"{secrets_file} is missing. Restore it from a backup: without it no key works."
            )
        handle = os.open(secrets_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(handle, "w") as out:
            json.dump({"key_pepper": secrets.token_hex(32), "signing_key": signing.generate()}, out)
    settings = Settings(
        env="production",
        local_scan=True,
        database_url=f"sqlite:///{database_file.resolve().as_posix()}",
        **json.loads(secrets_file.read_text("utf-8")),
    )  # type: ignore[call-arg]
    db = Database(settings.database_url)
    db.migrate()
    with db.system_tx() as tx:
        tenant = tx.one("SELECT tenant_id FROM tenants ORDER BY created_at LIMIT 1")
    if not tenant:
        _, key = create_tenant(db, "My organisation", settings.key_pepper, ALL_SCOPES, 90)
        return settings, db, key
    if not new_key:
        return settings, db, None
    with db.tenant_tx(tenant["tenant_id"]) as tx:
        _, key, _ = create_key(
            tx, tenant["tenant_id"], "sign-in key", ALL_SCOPES, 90, "cli", settings.key_pepper
        )
    return settings, db, key


def _free(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) != 0


def start(folder: Path, port: int, new_key: bool, browser: bool) -> int:
    if not _free(port):
        print(
            f"Port {port} is already in use. Layerwatch may be running already; otherwise try --port {port + 1}."
        )
        return 1
    try:
        settings, db, key = prepare(folder, new_key)
    except SetupProblem as problem:
        print(problem)
        return 1
    configure_logging(folder / "service.log")
    app = create_app(settings, db)
    worker = Worker(db, settings)
    thread = threading.Thread(target=worker.run, name="worker")
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_config=None,
            server_header=False,
            timeout_graceful_shutdown=10,
        )
    )
    url = f"http://127.0.0.1:{port}"
    line = "=" * 74
    print(f"\n{line}\n Layerwatch is running at {url}")
    if key:
        print(f"\n Your sign-in key (shown once - save it in a password manager):\n\n   {key}\n")
    else:
        print("\n Sign in with your saved key. Lost it? Stop, then start again with --new-key.\n")
    print(f" Data folder: {folder.resolve()}\n To stop: press Ctrl+C\n{line}\n", flush=True)

    def open_when_ready() -> None:
        for _ in range(100):
            if server.started:
                webbrowser.open(url)
                return
            time.sleep(0.1)

    thread.start()
    if browser:
        threading.Thread(target=open_when_ready, daemon=True).start()
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        print("Stopping...")
        worker.stop.set()
        thread.join(30)
        db.dispose()
        logging.shutdown()
    return 0
