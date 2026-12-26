import uuid

import pytest
from scenarios import intrusion, start_time
from sqlalchemy import text

from layerwatch.db import IsolationError

FAR = {"start": "2020-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}


@pytest.fixture
def pair(service):
    """Tenant `a` has data of every kind; `b` is a stranger with fully scoped keys."""
    a, b = service.tenant("a"), service.tenant("b")
    assert a.send([*intrusion(start_time()), {"layer": "nope"}]).status_code == 202
    service.drain()
    rule = {"name": "x", "reason": "known scanner", "host_pattern": "other-host"}
    assert a.call("POST", "/v1/suppressions", "admin", json=rule).status_code == 201
    return a, b


def test_lists_and_exports_contain_only_own_rows(pair):
    a, b = pair
    for path, key in (
        ("/v1/alerts?status=all", "read"),
        ("/v1/baselines", "read"),
        ("/v1/suppressions", "read"),
        ("/v1/dead-letters", "read"),
    ):
        assert a.call("GET", path, key).json()["items"], path
        assert b.call("GET", path, key).json()["items"] == [], path
    assert b.call("POST", "/v1/exports", json=FAR).json()["bundle"]["alerts"] == []
    assert a.call("POST", "/v1/exports", json=FAR).json()["bundle"]["alert_count"] > 0
    assert b.call("GET", "/v1/pipeline").json()["windows_evaluated"] == 0
    assert {e["tenant_id"] for e in b.call("GET", "/v1/audit", "admin").json()["items"]} == {b.tenant_id}
    b_keys = {k["key_id"] for k in b.call("GET", "/v1/keys", "admin").json()["items"]}
    a_keys = {k["key_id"] for k in a.call("GET", "/v1/keys", "admin").json()["items"]}
    assert len(b_keys) == 3 and not a_keys & b_keys


def test_foreign_ids_look_nonexistent_and_are_untouched(pair):
    a, b = pair
    alert = a.alerts()[0]["alert_id"]
    rule = a.call("GET", "/v1/suppressions").json()["items"][0]["suppression_id"]
    key = a.call("GET", "/v1/keys", "admin").json()["items"][0]["key_id"]
    attempts = [
        ("GET", "/v1/alerts/{}", alert, "read", None),
        ("POST", "/v1/alerts/{}/replay", alert, "read", None),
        ("DELETE", "/v1/suppressions/{}", rule, "admin", None),
        ("DELETE", "/v1/keys/{}", key, "admin", None),
        ("POST", "/v1/keys/{}/rotate", key, "admin", {}),
    ]
    for method, path, ident, who, body in attempts:
        foreign = b.call(method, path.format(ident), who, json=body)
        absent = b.call(method, path.format(uuid.uuid4()), who, json=body)
        assert foreign.status_code == absent.status_code == 404, path
        assert foreign.json()["detail"] == absent.json()["detail"]
    assert b.call("GET", "/v1/baselines/ws-1").status_code == 404
    assert b.call("DELETE", "/v1/baselines/ws-1", "admin").status_code == 404
    assert a.call("GET", f"/v1/alerts/{alert}").status_code == 200
    assert a.call("GET", "/v1/baselines/ws-1").status_code == 200
    assert a.call("GET", "/v1/suppressions").json()["items"][0]["active"]


def test_same_ids_hosts_and_idempotency_keys_do_not_collide(service):
    a, b = service.tenant(), service.tenant()
    events = intrusion(start_time())
    for tenant in (a, b):
        body = tenant.send(events, idem="shared-key-1").json()
        assert (body["accepted"], body["duplicates"]) == (len(events), 0)


def test_suppression_and_baseline_do_not_cross_tenants(service):
    a, b = service.tenant(), service.tenant()
    rule = {
        "name": "all ws-1",
        "reason": "lab host, expected",
        "host_pattern": "ws-1",
        "max_severity": "critical",
    }
    assert a.call("POST", "/v1/suppressions", "admin", json=rule).status_code == 201
    for tenant in (a, b):
        tenant.send(intrusion(start_time()))
    service.drain()
    assert a.alerts("open") == [] and a.alerts("suppressed")
    assert b.alerts("open")


def test_query_without_tenant_filter_is_refused(service):
    a, b = service.tenant(), service.tenant()
    with service.db.tenant_tx(a.tenant_id) as tx:
        with pytest.raises(IsolationError):
            tx.all("SELECT * FROM alerts")
        with pytest.raises(IsolationError):
            tx.all("SELECT * FROM alerts WHERE tenant_id = :tenant_id", tenant_id=b.tenant_id)
    with pytest.raises(IsolationError), service.db.tenant_tx(""):
        pass


def test_postgres_row_security_holds_without_any_filter(pair):
    """Bypasses the Python guard on purpose: the database alone must keep tenants apart."""
    a, b = pair
    db = a.service.db
    if db.is_sqlite:
        pytest.skip("row-level security is a PostgreSQL feature")
    tables = [
        "events",
        "alerts",
        "baselines",
        "suppressions",
        "dead_letters",
        "audit_log",
        "decision_inputs",
        "host_buckets",
        "idempotency_keys",
        "rate_counters",
        "audit_heads",
    ]
    for table in tables:
        with db.tenant_tx(b.tenant_id) as tx:
            owners = {r[0] for r in tx._conn.execute(text(f"SELECT tenant_id FROM {table}"))}
            assert owners <= {b.tenant_id}, table
        with db.tenant_tx(a.tenant_id) as tx:
            assert tx._conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() > 0, table
        with db.system_tx() as tx:  # the cross-tenant path cannot read telemetry either
            assert tx._conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0, table
        with db.engine.connect() as conn:  # and a pooled connection keeps no tenant from its last use
            assert conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0, table
    with db.tenant_tx(b.tenant_id) as tx:
        assert tx._conn.execute(text("UPDATE alerts SET severity = 'low'")).rowcount == 0
    with pytest.raises(Exception, match="row-level security"), db.tenant_tx(b.tenant_id) as tx:
        tx._conn.execute(text("INSERT INTO rate_counters VALUES (:t, 'x', 1, 1)"), {"t": a.tenant_id})
