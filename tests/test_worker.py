import random
import threading

import pytest
from scenarios import C2, browsing, event, intrusion, start_time

from layerwatch import correlate, worker
from layerwatch.util import DAY_US, US
from layerwatch.worker import Worker


def hashes(tenant):
    rows = tenant.rows(
        "SELECT host_id, bucket_start, decision_hash, summary FROM host_buckets"
        " WHERE tenant_id = :tenant_id ORDER BY host_id, bucket_start"
    )
    return [tuple(r.values()) for r in rows]


def test_intrusion_raises_one_correlated_alert_with_evidence(service):
    t = service.tenant()
    start = start_time()
    t.send(intrusion(start, minutes=40) + browsing(start))
    service.drain()
    opened = t.alerts("open")
    assert len(opened) == 1  # later overlapping windows fall under the cooldown
    alert = opened[0]
    assert alert["severity"] == "critical"
    evidence = alert["evidence"]
    assert set(evidence["score_breakdown"]["linked_layers"]) >= {"network", "tls", "host"}
    assert {"NET_BEACON", "TLS_SELF_SIGNED", "HOST_SUSPICIOUS_LINEAGE"} <= set(evidence["rule_codes"])
    assert evidence["primary_entity"] == f"ip:{C2}"
    assert all(f["sample_event_ids"] for f in evidence["findings"])
    held = t.alerts("suppressed")
    assert held and all(a["status_reason"] == f"cooldown:{alert['alert_id']}" for a in held)
    assert t.call("GET", "/v1/pipeline").json()["windows_pending"] == 0


def test_browsing_alone_is_quiet(service):
    t = service.tenant()
    t.send(browsing(start_time()))
    service.drain()
    assert t.alerts() == []


def test_result_does_not_depend_on_batching_or_order(service):
    start = start_time()
    events = intrusion(start, minutes=30) + browsing(start)
    one, many = service.tenant(), service.tenant()
    one.send(events)
    shuffled = random.Random(3).sample(events, len(events))
    for i in range(0, len(shuffled), 97):
        many.send(shuffled[i : i + 97])
    service.drain()
    assert hashes(one) == hashes(many) and len(hashes(one)) >= 6
    assert [a["decision_hash"] for a in one.alerts()] and sorted(
        a["decision_hash"] for a in one.alerts()
    ) == sorted(a["decision_hash"] for a in many.alerts())


def test_replay_reproduces_every_alert(service):
    t = service.tenant()
    start = start_time()
    t.send(browsing(start - 6 * 3600 * US) + intrusion(start, minutes=30))
    service.drain()
    for alert in t.alerts():
        result = t.call("POST", f"/v1/alerts/{alert['alert_id']}/replay").json()
        assert result["match"] and result["inputs_unchanged"] and result["rule_set_unchanged"]


def test_replay_exposes_altered_evidence_and_missing_evidence(service):
    t = service.tenant()
    t.send(intrusion(start_time()))
    service.drain()
    path = f"/v1/alerts/{t.alerts()[0]['alert_id']}/replay"
    with service.db.tenant_tx(t.tenant_id) as tx:
        tx.run(
            "UPDATE events SET payload = REPLACE(payload, :a, :b) WHERE tenant_id = :tenant_id"
            " AND event_id = 'ws-1-network-3'",
            a='"bytes_out":512',
            b='"bytes_out":513',
        )
    result = t.call("POST", path).json()
    assert not result["match"] and not result["inputs_unchanged"]
    with service.db.tenant_tx(t.tenant_id) as tx:
        tx.run("DELETE FROM events WHERE tenant_id = :tenant_id AND event_id = 'ws-1-network-3'")
    assert t.call("POST", path).status_code == 410


def test_late_event_supersedes_and_old_alert_still_replays(service):
    t = service.tenant()
    start = start_time()
    events = intrusion(start)
    host_event, rest = events[0], events[1:]
    t.send(rest)
    service.drain()
    before = t.alerts("open")
    t.send([host_event])
    service.drain()
    after = t.alerts("open")
    assert len(after) == 1 and after[0]["score"] > before[0]["score"]
    old = t.call("GET", f"/v1/alerts/{before[0]['alert_id']}").json()
    assert old["status"] == "superseded"
    assert t.call("POST", f"/v1/alerts/{old['alert_id']}/replay").json()["match"]


def test_suppression_limits(service):
    t = service.tenant()
    rule = {"name": "c2 lab", "reason": "red-team range", "entity_pattern": f"ip:{C2}", "expires_in_days": 5}
    made = t.call("POST", "/v1/suppressions", "admin", json=rule).json()
    start = start_time()
    t.send(intrusion(start, "ws-1"))
    service.drain()
    assert t.alerts("open")[0]["severity"] == "critical"  # default max_severity is high
    t.call("DELETE", f"/v1/suppressions/{made['suppression_id']}", "admin")
    made = t.call("POST", "/v1/suppressions", "admin", json={**rule, "max_severity": "critical"}).json()
    t.send(intrusion(start, "ws-2"))
    service.drain()
    held = [a for a in t.alerts() if a["host_id"] == "ws-2"]
    assert held and {a["status_reason"] for a in held} == {f"rule:{made['suppression_id']}"}
    for vague in ({}, {"host_pattern": "*"}, {"entity_pattern": "ip:*"}):
        body = {"name": "x", "reason": "too broad to allow", **vague}
        assert t.call("POST", "/v1/suppressions", "admin", json=body).status_code == 422


def test_alerting_entities_are_not_learned(service):
    t = service.tenant()
    t.send(intrusion(start_time(), minutes=30))
    service.drain()
    assert C2 not in repr(t.rows("SELECT summary FROM host_buckets WHERE tenant_id = :tenant_id"))


def test_baseline_reset(service):
    t = service.tenant()
    start = start_time(8)
    t.send(browsing(start) + [event("dns", 9999, start + 3 * 3600 * US, qname="x.example.com")])
    service.drain()
    assert t.call("GET", "/v1/baselines/WS-1").json()["baseline"]["buckets"] == 6
    assert t.call("DELETE", "/v1/baselines/ws-1", "admin").status_code == 204
    t.send([event("dns", 10000, start + 3 * 3600 * US + 1, qname="y.example.com")])
    service.drain()
    assert t.call("GET", "/v1/baselines/ws-1").json()["baseline"]["buckets"] == 0


def test_parallel_workers_do_not_duplicate(service):
    t = service.tenant()
    start = start_time()
    for n in range(6):
        t.send(intrusion(start, f"ws-{n}", minutes=20))
    errors = []

    def work():
        try:
            w = Worker(service.db, service.settings)
            while w.run_once():
                pass
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(4)]
    [th.start() for th in threads]
    [th.join(60) for th in threads]
    assert not errors
    service.drain()
    opened = t.alerts("open")
    assert sorted(a["host_id"] for a in opened) == [f"ws-{n}" for n in range(6)]
    assert not t.rows("SELECT * FROM host_queue WHERE tenant_id = :tenant_id")


def test_crashed_worker_lease_is_taken_over(service, monkeypatch):
    t = service.tenant()
    t.send(intrusion(start_time()))
    dead = Worker(service.db, service.settings)
    assert dead._claim()
    assert not service.worker.run_once()  # the lease is respected while it lasts
    real = worker.now_us
    monkeypatch.setattr(worker, "now_us", lambda: real() + 300 * US)
    # Other tests share the database, and their hosts may have become due in these five minutes too.
    service.drain()
    assert t.alerts("open")
    with pytest.raises(worker.LeaseLost):
        dead._step(t.tenant_id, "ws-1")


def test_poison_window_is_parked_without_blocking_others(service, monkeypatch):
    bad, good = service.tenant(), service.tenant()
    bad.send(intrusion(start_time(), "ws-bad"))
    good.send(intrusion(start_time(), "ws-good"))
    real_eval, real_now = correlate.evaluate_window, worker.now_us

    def flaky(tx, host_id, *args):
        if host_id == "ws-bad":
            raise ZeroDivisionError
        return real_eval(tx, host_id, *args)

    monkeypatch.setattr(worker, "evaluate_window", flaky)
    skew = iter(range(0, 10**9, 600))
    monkeypatch.setattr(worker, "now_us", lambda: real_now() + next(skew) * US)
    for _ in range(40):
        service.worker.run_once()
    assert good.alerts("open")
    assert bad.call("GET", "/v1/pipeline").json()["windows_failed"] == 1


def test_stop_is_graceful(service):
    w = Worker(service.db, service.settings)
    thread = threading.Thread(target=w.run)
    thread.start()
    w.stop.set()
    thread.join(15)
    assert not thread.is_alive()


def test_retention_keeps_alert_evidence(service, monkeypatch):
    t = service.tenant()
    start = start_time()
    t.send(intrusion(start) + browsing(start - 20 * 3600 * US, "quiet"))
    service.drain()
    alert = t.alerts("open")[0]
    real = worker.now_us
    monkeypatch.setattr(worker, "now_us", lambda: real() + 60 * DAY_US)
    service.worker.purge()
    assert {
        r["host_id"] for r in t.rows("SELECT DISTINCT host_id FROM events WHERE tenant_id = :tenant_id")
    } == {"ws-1"}
    assert t.call("POST", f"/v1/alerts/{alert['alert_id']}/replay").json()["match"]
    assert t.call("GET", "/v1/audit/verify", "admin").json()["valid"]
