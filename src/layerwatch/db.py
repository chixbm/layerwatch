"""Database access. Nothing outside this module opens a transaction.

`tenant_tx` binds :tenant_id itself and refuses SQL that does not mention it, so a missing tenant
filter is an exception and not a leak. On PostgreSQL, row-level security enforces the same rule
again inside the database.
"""

import hashlib
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from importlib import resources
from typing import Any

from sqlalchemy import Connection, create_engine, event, text

from .util import now_us

Row = Mapping[str, Any]


class IsolationError(RuntimeError):
    pass


class Tx:
    def __init__(self, conn: Connection, tenant_id: str | None):
        self._conn = conn
        self.tenant_id = tenant_id
        self.is_pg = conn.dialect.name == "postgresql"

    def _bind(self, sql: str, params: dict[str, Any]) -> dict[str, Any]:
        if self.tenant_id is None:
            return params
        if ":tenant_id" not in sql:
            raise IsolationError("tenant-scoped SQL must filter on :tenant_id")
        if params.get("tenant_id", self.tenant_id) != self.tenant_id:
            raise IsolationError("tenant_id does not match the transaction's tenant")
        return {**params, "tenant_id": self.tenant_id}

    def all(self, sql: str, **params: Any) -> list[Row]:
        return [dict(r) for r in self._conn.execute(text(sql), self._bind(sql, params)).mappings()]

    def one(self, sql: str, **params: Any) -> Row | None:
        rows = self.all(sql, **params)
        return rows[0] if rows else None

    def run(self, sql: str, **params: Any) -> int:
        return self._conn.execute(text(sql), self._bind(sql, params)).rowcount

    def many(self, sql: str, rows: Sequence[dict[str, Any]]) -> None:
        if rows:
            self._conn.execute(text(sql), [self._bind(sql, r) for r in rows])

    def in_list(self, sql: str, column: str, values: Sequence[str], **params: Any) -> list[Row]:
        """SELECT ... WHERE ... AND {in}, in chunks below SQLite's bind limit."""
        out: list[Row] = []
        for i in range(0, len(values), 500):
            chunk = {f"v{n}": v for n, v in enumerate(values[i : i + 500])}
            clause = f"{column} IN ({', '.join(':' + k for k in chunk)})"
            out += self.all(sql.replace("{in}", clause), **chunk, **params)
        return out


class Database:
    def __init__(self, url: str, pool_size: int = 10):
        self.is_sqlite = url.startswith("sqlite")
        if self.is_sqlite:
            self.engine = create_engine(url, connect_args={"timeout": 30, "check_same_thread": False})
            event.listen(self.engine, "connect", _sqlite_connect)
            event.listen(self.engine, "begin", _sqlite_begin)
        else:
            self.engine = create_engine(
                url,
                pool_size=pool_size,
                max_overflow=pool_size,
                pool_pre_ping=True,
                pool_timeout=10,
                connect_args={"options": "-c statement_timeout=30000 -c lock_timeout=10000"},
            )

    @contextmanager
    def tenant_tx(self, tenant_id: str) -> Iterator[Tx]:
        if not tenant_id:
            raise IsolationError("tenant_id is required")
        with self.engine.begin() as conn:
            if not self.is_sqlite:
                conn.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tenant_id})
            yield Tx(conn, tenant_id)

    @contextmanager
    def system_tx(self) -> Iterator[Tx]:
        """Key lookup, queue claims, heartbeats and tenant provisioning only.

        On PostgreSQL this cannot see telemetry: no policy on those tables admits it.
        """
        with self.engine.begin() as conn:
            if not self.is_sqlite:
                conn.execute(text("SELECT set_config('app.system', 'on', true)"))
            yield Tx(conn, None)

    def dispose(self) -> None:
        self.engine.dispose()

    # --- migrations -------------------------------------------------------------------------

    def _scripts(self) -> list[tuple[str, str]]:
        dialect = "sqlite" if self.is_sqlite else "postgresql"
        found = []
        for item in resources.files("layerwatch.migrations").iterdir():
            match = re.fullmatch(r"(\d{4}_\w+)(?:\.(\w+))?\.sql", item.name)
            if match and match[2] in (None, dialect):
                found.append((match[1], item.read_text("utf-8").replace("\r\n", "\n")))
        return sorted(found)

    def migrate(self) -> list[str]:
        applied = []
        with self.engine.begin() as conn:
            if not self.is_sqlite:
                conn.execute(text("SELECT pg_advisory_xact_lock(727466)"))
            conn.exec_driver_sql(
                "CREATE TABLE IF NOT EXISTS schema_migrations "
                "(version TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at BIGINT NOT NULL)"
            )
            done = {r.version: r.checksum for r in conn.execute(text("SELECT * FROM schema_migrations"))}
            for version, script in self._scripts():
                checksum = hashlib.sha256(script.encode()).hexdigest()
                if version in done:
                    if done[version] != checksum:
                        raise RuntimeError(f"migration {version} changed after it was applied")
                    continue
                if self.is_sqlite:
                    for statement in _split_sqlite(script):
                        conn.exec_driver_sql(statement)
                else:
                    conn.exec_driver_sql(script.replace("%", "%%"))
                conn.execute(
                    text("INSERT INTO schema_migrations VALUES (:v, :c, :t)"),
                    {"v": version, "c": checksum, "t": now_us()},
                )
                applied.append(version)
        return applied

    def problems(self) -> list[str]:
        """Reasons this process should not take traffic; empty means ready."""
        with self.engine.connect() as conn:
            done = {r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))}
            issues = [f"migration {v} is not applied" for v, _ in self._scripts() if v not in done]
            if not self.is_sqlite:
                bypass = conn.execute(
                    text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
                ).scalar()
                if bypass:
                    issues.append("database role bypasses row-level security")
        return issues


def _split_sqlite(script: str) -> list[str]:
    import sqlite3

    statements, buffer = [], ""
    for line in script.splitlines():
        if not buffer and (not line.strip() or line.lstrip().startswith("--")):
            continue
        buffer += line + "\n"
        if sqlite3.complete_statement(buffer):
            statements.append(buffer)
            buffer = ""
    return statements


def _sqlite_connect(dbapi_conn: Any, _: Any) -> None:
    dbapi_conn.isolation_level = None  # transactions are started explicitly below
    for pragma in ("journal_mode=WAL", "synchronous=FULL", "foreign_keys=ON", "busy_timeout=30000"):
        dbapi_conn.execute(f"PRAGMA {pragma}")


def _sqlite_begin(conn: Connection) -> None:
    conn.exec_driver_sql("BEGIN IMMEDIATE")
