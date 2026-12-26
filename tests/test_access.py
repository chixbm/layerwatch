import re

import pytest
from scenarios import event

from layerwatch import auth
from layerwatch.api.account_routes import router as account_router
from layerwatch.api.routes import router
from layerwatch.util import now_us


def dns(index=1):
    return event("dns", index, now_us() - 10**6, qname="a.example.com")


def test_every_v1_route_needs_a_key(service):
    routes = [(m, r.path) for r in [*router.routes, *account_router.routes] for m in r.methods]
    assert len(routes) == 28
    for method, path in routes:
        path = re.sub(r"\{host_id\}", "h", path)
        path = re.sub(r"\{\w+\}", "00000000-0000-0000-0000-000000000000", path)
        assert (
            service.client.request(method, path, headers={"Idempotency-Key": "x" * 10}).status_code == 401
        ), path


def test_scopes_are_separate_and_denials_are_audited(service):
    t = service.tenant()
    assert t.call("GET", "/v1/alerts", "ingest").status_code == 403
    assert t.call("GET", "/v1/alerts", "admin").status_code == 403
    assert t.call("GET", "/v1/audit", "read").status_code == 403
    assert (
        t.call("POST", "/v1/ingest", "read", json=[dns()], headers={"Idempotency-Key": "x" * 10}).status_code
        == 403
    )
    denied = [e for e in t.call("GET", "/v1/audit", "admin").json()["items"] if e["outcome"] == "denied"]
    assert len(denied) == 4


def test_key_lifecycle(service):
    t = service.tenant()
    made = t.call("POST", "/v1/keys", "admin", json={"name": "sensor", "scopes": ["read"]}).json()
    assert t.call("GET", "/v1/alerts", made["key"]).status_code == 200
    rotated = t.call("POST", f"/v1/keys/{made['key_id']}/rotate", "admin", json={"grace_hours": 1}).json()
    assert t.call("GET", "/v1/alerts", made["key"]).status_code == 200  # still in its grace period
    assert t.call("GET", "/v1/alerts", rotated["key"]).status_code == 200
    again = t.call("POST", f"/v1/keys/{rotated['key_id']}/rotate", "admin", json={"grace_hours": 0}).json()
    assert t.call("GET", "/v1/alerts", rotated["key"]).status_code == 401
    assert t.call("DELETE", f"/v1/keys/{again['key_id']}", "admin").status_code == 204
    assert t.call("GET", "/v1/alerts", again["key"]).status_code == 401
    stored = repr(t.rows("SELECT * FROM api_keys WHERE tenant_id = :tenant_id"))
    assert made["key"].split("_", 2)[2] not in stored
    assert made["key"] not in t.call("GET", "/v1/keys", "admin").text


def test_expired_key_wrong_secret_and_disabled_tenant(service):
    t = service.tenant()
    with service.db.tenant_tx(t.tenant_id) as tx:
        _, old, _ = auth.create_key(tx, t.tenant_id, "old", ["read"], -1, "test", "p" * 32)
    assert t.call("GET", "/v1/alerts", old).status_code == 401
    assert t.call("GET", "/v1/alerts", t.read[:-3] + "abc").status_code == 401
    assert auth.authenticate(service.db, f"Bearer {t.read}", "another pepper") is None
    with service.db.system_tx() as tx:
        tx.run("UPDATE tenants SET status = 'disabled' WHERE tenant_id = :t", t=t.tenant_id)
    assert t.call("GET", "/v1/alerts").status_code == 401


def test_per_key_limit(make_service):
    t = make_service(key_requests_per_minute=5).tenant()
    codes = [t.call("GET", "/v1/alerts").status_code for _ in range(12)]
    # A minute boundary during the loop can let a few more through, never all.
    assert codes[:5] == [200] * 5 and codes.count(429) >= 2
    assert t.call("GET", "/v1/keys", "admin").status_code == 200  # another key has its own budget
    assert int(t.call("GET", "/v1/alerts").headers.get("retry-after", 1)) >= 1


def test_tenant_limit_spans_keys_but_not_tenants(make_service):
    service = make_service(tenant_requests_per_minute=6)
    a, b = service.tenant(), service.tenant()
    codes = [
        a.call("GET", p, k).status_code
        for _ in range(8)
        for p, k in (("/v1/alerts", "read"), ("/v1/keys", "admin"))
    ]
    assert codes.count(429) >= 4
    assert b.call("GET", "/v1/alerts").status_code == 200


def test_record_limit_stores_nothing(make_service):
    t = make_service(tenant_records_per_minute=10).tenant()
    assert t.send([dns(i) for i in range(11)]).status_code == 429
    assert t.send([dns(i) for i in range(10)]).status_code == 202


def test_tenant_override_beats_default(make_service):
    service = make_service(tenant_requests_per_minute=1)
    t = service.tenant()
    with service.db.system_tx() as tx:
        tx.run("UPDATE tenants SET requests_per_minute = 50 WHERE tenant_id = :t", t=t.tenant_id)
    assert [t.call("GET", "/v1/alerts").status_code for _ in range(5)] == [200] * 5


def test_failed_logins_are_throttled(make_service):
    service = make_service(auth_failures_per_minute=3)
    codes = [
        service.client.get("/v1/alerts", headers={"Authorization": "Bearer nope"}).status_code
        for _ in range(8)
    ]
    assert codes[:3] == [401] * 3 and 429 in codes


def test_body_cap_counts_real_bytes(make_service):
    t = make_service(max_body_bytes=2048).tenant()

    def chunks():
        for _ in range(100):
            yield b"x" * 1024

    headers = {"Idempotency-Key": "x" * 10, "Content-Type": "application/x-ndjson"}
    assert t.call("POST", "/v1/ingest", "ingest", content=chunks(), headers=headers).status_code == 413
    big = {"name": "x" * 5000, "scopes": ["read"]}
    assert t.call("POST", "/v1/keys", "admin", json=big).status_code == 413


def test_request_id_health_and_error_bodies(service):
    t = service.tenant()
    assert service.client.get("/healthz").status_code == 200
    ready = service.client.get("/readyz")
    assert ready.status_code == 200, ready.text
    assert b"layerwatch_http_requests_total" in service.client.get("/metrics").content
    assert (
        t.call("GET", "/v1/alerts", headers={"X-Request-ID": "my-trace-0001"}).headers["x-request-id"]
        == "my-trace-0001"
    )
    assert t.call("GET", "/v1/alerts", headers={"X-Request-ID": "bad id"}).headers["x-request-id"] != "bad id"
    reply = t.call("POST", "/v1/keys", "admin", json={"name": "n", "scopes": ["s3cret-looking"]})
    assert reply.status_code == 422 and "s3cret-looking" not in reply.text


@pytest.mark.parametrize(
    "path",
    [
        "/v1/alerts?cursor=%00",
        "/v1/alerts?cursor=W10",
        "/v1/alerts?limit=1000",
        "/v1/alerts/not-a-uuid",
        "/v1/baselines?after_host=%00",
        "/v1/alerts?host_id=%00",
    ],
)
def test_hostile_parameters_are_422(service, path):
    assert service.tenant().call("GET", path).status_code == 422
