"""Every test using `service` runs on SQLite, and also on PostgreSQL when LW_TEST_PG_URL points at a
disposable server (superuser URL). The service itself always connects as an unprivileged role."""

import os
import secrets
import uuid
from dataclasses import dataclass, field

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, make_url, text

from layerwatch import auth, signing
from layerwatch.api.app import create_app
from layerwatch.cli import create_tenant
from layerwatch.config import Settings
from layerwatch.db import Database
from layerwatch.worker import Worker

PG_URL = os.environ.get("LW_TEST_PG_URL")


@pytest.fixture(scope="session", params=["sqlite", "postgresql"])
def db_url(request, tmp_path_factory):
    if request.param == "sqlite":
        url = f"sqlite:///{(tmp_path_factory.mktemp('db') / 'test.db').as_posix()}"
        Database(url).migrate()
        yield url
        return
    if not PG_URL:
        pytest.skip("LW_TEST_PG_URL is not set")
    base = make_url(PG_URL).set(drivername="postgresql+psycopg")
    name, password = f"lw_test_{secrets.token_hex(4)}", secrets.token_hex(12)
    admin = create_engine(base, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name}"))
    Database(base.set(database=name).render_as_string(hide_password=False)).migrate()
    with admin.connect() as conn:
        conn.execute(text(f"CREATE ROLE {name} LOGIN PASSWORD '{password}' IN ROLE layerwatch_app"))
    app_url = base.set(database=name, username=name, password=password)
    yield app_url.render_as_string(hide_password=False)
    with admin.connect() as conn:
        conn.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        conn.execute(text(f"DROP ROLE {name}"))


@dataclass
class Tenant:
    service: "Service"
    tenant_id: str
    admin: str
    ingest: str
    read: str

    def call(self, method, path, key="read", **kwargs):
        headers = {"Authorization": f"Bearer {getattr(self, key, key)}", **kwargs.pop("headers", {})}
        return self.service.client.request(method, path, headers=headers, **kwargs)

    def send(self, records, idem=None, **kwargs):
        return self.call(
            "POST",
            "/v1/ingest",
            "ingest",
            json=records,
            headers={"Idempotency-Key": idem or uuid.uuid4().hex},
            **kwargs,
        )

    def alerts(self, status="all"):
        return self.call("GET", f"/v1/alerts?status={status}&limit=200").json()["items"]

    def rows(self, sql, **params):
        with self.service.db.tenant_tx(self.tenant_id) as tx:
            return tx.all(sql, **params)


@dataclass
class Service:
    db: Database
    settings: Settings
    clients: list = field(default_factory=list)

    def __post_init__(self):
        self.client = TestClient(create_app(self.settings, self.db), raise_server_exceptions=False)
        self.worker = Worker(self.db, self.settings)

    def tenant(self, name="t"):
        tenant_id, admin = create_tenant(self.db, name, self.settings.key_pepper)
        made = []
        with self.db.tenant_tx(tenant_id) as tx:
            for scope in ("ingest", "read"):
                made.append(
                    auth.create_key(tx, tenant_id, scope, [scope], 30, "test", self.settings.key_pepper)[1]
                )
        return Tenant(self, tenant_id, admin, *made)

    def drain(self):
        for _ in range(500):
            if not self.worker.run_once():
                return
        raise AssertionError("queue did not drain")


@pytest.fixture
def make_service(db_url):
    made = []

    def build(**overrides):
        values = {
            "database_url": db_url,
            "key_pepper": "p" * 32,
            "signing_key": signing.generate(),
            "worker_debounce_seconds": 0,
            "window_grace_seconds": 0,
            "key_requests_per_minute": 100_000,
            "tenant_requests_per_minute": 100_000,
            "tenant_records_per_minute": 10_000_000,
            **overrides,
        }
        settings = Settings(_env_file=None, **values)
        made.append(Service(Database(db_url), settings))
        return made[-1]

    yield build
    for service in made:
        service.db.dispose()


@pytest.fixture
def service(make_service):
    return make_service()
