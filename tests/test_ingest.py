import json
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from scenarios import event, intrusion, start_time

from layerwatch.util import DAY_US, iso, now_us


def dns(index=1, **fields):
    return {**event("dns", index, now_us() - 10**6, qname="a.example.com"), **fields}


def count(tenant, table="events"):
    return tenant.rows(f"SELECT COUNT(*) AS n FROM {table} WHERE tenant_id = :tenant_id")[0]["n"]


def test_retry_returns_first_response_and_stores_once(service):
    t = service.tenant()
    batch = [dns(1), dns(2), {"bad": 1}]
    first, second = t.send(batch, "retry-0001"), t.send(batch, "retry-0001")
    assert first.status_code == second.status_code == 202
    assert first.json() == second.json()
    assert (first.headers["idempotency-replayed"], second.headers["idempotency-replayed"]) == (
        "false",
        "true",
    )
    assert (count(t), count(t, "dead_letters")) == (2, 1)


def test_key_reuse_with_other_body_is_refused(service):
    t = service.tenant()
    t.send([dns(1)], "retry-0001")
    assert t.send([dns(2)], "retry-0001").status_code == 409
    assert count(t) == 1


def test_concurrent_duplicates_ingest_once(service):
    t = service.tenant()
    batch = [dns(i) for i in range(40)]
    with ThreadPoolExecutor(8) as pool:
        replies = list(pool.map(lambda _: t.send(batch, "race-00001"), range(8)))
    assert {r.status_code for r in replies} == {202}
    assert len({r.text for r in replies}) == 1
    assert count(t) == 40
    with ThreadPoolExecutor(8) as pool:  # different keys, same events, opposite order
        replies = list(pool.map(lambda i: t.send(batch[:: 1 if i % 2 else -1] + [dns(100 + i)]), range(8)))
    assert {r.status_code for r in replies} == {202}
    assert count(t) == 48


def test_idempotency_key_is_required(service):
    t = service.tenant()
    assert t.call("POST", "/v1/ingest", "ingest", json=[dns()]).status_code == 422


def test_event_id_dedup_and_conflict(service):
    t = service.tenant()
    record = dns(1)
    t.send([record])
    body = t.send([record, {**record, "qname": "changed.example.com"}]).json()
    assert (body["accepted"], body["duplicates"], body["quarantined"]) == (0, 1, 1)
    assert t.call("GET", "/v1/dead-letters").json()["items"][0]["reason"] == "event_id_conflict"


@pytest.mark.parametrize(
    "change",
    [
        {"unknown_field": 1},
        {"layer": "http"},
        {"event_id": None},
        {"event_id": "a b"},
        {"ts": 5},
        {"ts": "2026-01-01"},
        {"ts": "2026-01-01T00:00:00"},
        {"host_id": "../x"},
        {"qtype": 1},
        {"answers": ["not-ip"]},
        {"qname": "a" * 254},
        {"attributes": {"a": {"nested": 1}}},
        {"attributes": {str(i): 1 for i in range(40)}},
        {"qname": "x" * 9000},
        {"ts": iso(now_us() - 40 * DAY_US)},
        {"ts": iso(now_us() + DAY_US)},
        {"schema_version": "2"},
    ],
)
def test_bad_record_is_quarantined_and_the_rest_accepted(service, change):
    t = service.tenant()
    body = t.send([dns(1), dns(2, **change), dns(3)]).json()
    assert (body["accepted"], body["quarantined"]) == (2, 1)
    letter = t.call("GET", "/v1/dead-letters").json()["items"][0]
    assert letter["record_index"] == 1 and letter["errors"]


def test_jsonl_with_hostile_lines(service):
    t = service.tenant()
    lines = [
        json.dumps(dns(1)),
        "{broken",
        "[" * 100_000,
        '{"a":NaN}',
        '{"layer":"dns","layer":"dns"}',
        "123",
        '{"attributes":{"x":1e999}}',
        json.dumps(dns(2, attributes={"note": "nul \x00 and \ud800"})),
        "9" * 5000,
        "",
        json.dumps(dns(3)),
    ]
    raw = "\n".join(lines).encode() + b"\n\xff\xfe\n"
    reply = t.call(
        "POST",
        "/v1/ingest",
        "ingest",
        content=raw,
        headers={"Idempotency-Key": uuid.uuid4().hex, "Content-Type": "application/x-ndjson"},
    )
    assert reply.status_code == 202, reply.text
    body = reply.json()
    assert body["received"] == 11 and body["accepted"] >= 2
    assert body["accepted"] + body["quarantined"] == 11
    assert len(t.call("GET", "/v1/dead-letters").json()["items"]) == body["quarantined"]


@pytest.mark.parametrize(
    ("content", "kind", "status"),
    [
        (b"{", "application/json", 400),
        (b"{}", "application/json", 400),
        (b"[]", "application/json", 400),
        (b"x", "text/plain", 415),
        (b"", "application/x-ndjson", 400),
    ],
)
def test_unusable_batches(service, content, kind, status):
    reply = service.tenant().call(
        "POST",
        "/v1/ingest",
        "ingest",
        content=content,
        headers={"Idempotency-Key": uuid.uuid4().hex, "Content-Type": kind},
    )
    assert reply.status_code == status


def test_secrets_never_reach_storage(service):
    t = service.tenant()
    secret = "Sup3rS3cretValue99"
    good = event(
        "host",
        1,
        now_us() - 10**6,
        pid=1,
        image="/usr/bin/curl",
        command_line=f'curl -H "Authorization: Bearer {secret}" --password {secret} https://u:{secret}@h/?token={secret}',
        attributes={"session_token": secret, "Cookie": secret, "note": f"password={secret}"},
    )
    bad = [
        {**dns(5), "weird": secret},
        {**dns(6), "password": secret},
        {**dns(7), "qname": {"token": secret}},
        secret,
        {**dns(8), "attributes": {"api_key": secret, "x": [secret]}},
    ]
    assert t.send([good, *bad]).json()["quarantined"] == 5
    raw = t.call(
        "POST",
        "/v1/ingest",
        "ingest",
        content=f'{{"password": "{secret}"'.encode(),
        headers={"Idempotency-Key": "secret-raw-1", "Content-Type": "application/x-ndjson"},
    )
    assert raw.json()["quarantined"] == 1
    for table in ("events", "dead_letters", "audit_log", "idempotency_keys"):
        stored = repr(t.rows(f"SELECT * FROM {table} WHERE tenant_id = :tenant_id"))
        assert secret not in stored, table
    assert "[REDACTED" in repr(t.rows("SELECT payload FROM events WHERE tenant_id = :tenant_id"))


def test_failed_batch_leaves_nothing_behind(make_service):
    service = make_service(max_pending_windows=2)
    t = service.tenant()
    reply = t.send(intrusion(start_time(), minutes=40), "too-many-01")
    assert reply.status_code == 429 and reply.headers["retry-after"]
    assert count(t) == count(t, "idempotency_keys") == count(t, "host_queue") == 0
