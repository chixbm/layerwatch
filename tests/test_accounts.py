import json
import random
import uuid

import pytest
from sqlalchemy import text

from layerwatch import accounts, worker
from layerwatch.detection.rulesets import get_account
from layerwatch.util import US, iso, now_us

RULES = get_account("accounts-2026.12.1")
CURRENT = get_account("accounts-2026.12.2")
HOUR = 3600 * US
WORDS = (
    "model answer clear because evidence supports claim however reader needs context example shows result step "
    "first second compare value reason detail explain correct wrong source check method output"
).split()


def prose(seed, n=80):
    rng = random.Random(seed)
    return " ".join(rng.choice(WORDS) for _ in range(n))


def ev(account, kind, hours_ago=1.0, **fields):
    return {
        "event_id": uuid.uuid4().hex,
        "account_id": account,
        "kind": kind,
        "ts": iso(now_us() - int(hours_ago * HOUR)),
        **fields,
    }


def login(account, hours_ago=1.0, ip="81.2.69.1", **fields):
    return ev(account, "login", hours_ago, ip=ip, **{"network_type": "residential", **fields})


def work(account, task, hours_ago=1.0, spent=500, **fields):
    return ev(account, "work", hours_ago, task_id=task, seconds_spent=spent, expected_seconds=600, **fields)


def send(tenant, records, idem=None):
    reply = tenant.call(
        "POST",
        "/v1/accounts/ingest",
        "ingest",
        json=records,
        headers={"Idempotency-Key": idem or uuid.uuid4().hex},
    )
    assert reply.status_code == 202, reply.text
    return reply.json()


def cases(tenant, status="all"):
    return tenant.call("GET", f"/v1/account-cases?status={status}&limit=200").json()["items"]


def codes(tenant, account):
    return {
        c for case in cases(tenant) if case["account_id"] == account for c in case["evidence"]["rule_codes"]
    }


def honest(account, seed, ip):
    out = [
        ev(account, "signup", 50, ip=ip, device_id=f"dev-{account}"),
        ev(
            account,
            "identity",
            50,
            payout=f"IBAN{seed}",
            phone=f"+1555000{seed}",
            email=f"{account}@mail.test",
        ),
    ]
    for i in range(15):
        out += [
            login(account, 40 - i, ip=ip, device_id=f"dev-{account}", latitude=36.8, longitude=10.1),
            work(
                account,
                f"task-{i}",
                40 - i,
                400 + i,
                answer=prose(seed * 100 + i),
                quality_permille=850,
                pasted_permille=50,
            ),
        ]
    return out


def test_honest_accounts_raise_nothing(service):
    t = service.tenant()
    for i in range(5):
        send(t, honest(f"w{i}", i + 1, f"81.2.69.{i}"))
    service.drain()
    assert cases(t) == []
    assert t.call("GET", "/v1/accounts/w1").json()["score"] == 0


def test_duplicate_account_flags_both_sides_whatever_the_order(service):
    t = service.tenant()
    send(t, honest("first", 1, "81.2.69.1") + [ev("first", "identity", 45, payout="TN59 1000 6035")])
    service.drain()
    assert cases(t) == []
    send(t, [login("second", device_id="dev-first"), ev("second", "identity", payout="tn59-1000-6035")])
    service.drain()
    for one, other in (("first", "second"), ("second", "first")):
        case = next(c for c in cases(t, "open") if c["account_id"] == one)
        assert case["severity"] == "high" and case["evidence"]["linked_accounts"] == [other]
        assert {"ACCT_SHARED_PAYOUT", "ACCT_SHARED_DEVICE"} <= set(case["evidence"]["rule_codes"])


def test_weak_signals_open_low_cases_and_a_campus_opens_none(service):
    t = service.tenant()
    send(t, [login("vpn-user", h, ip=f"185.1.1.{h}", network_type="vpn") for h in range(1, 20)])
    send(t, [login(a, device_id="family-laptop", ip="81.2.69.9") for a in ("sister", "brother")])
    send(t, [login(f"student{i}", ip="81.2.70.1") for i in range(40)])
    service.drain()
    assert {(c["account_id"], c["severity"]) for c in cases(t)} == {
        ("vpn-user", "low"),
        ("sister", "low"),
        ("brother", "low"),
    }
    strong = t.call("GET", "/v1/account-cases?min_severity=medium").json()["items"]
    assert strong == []


def tasks(**fields):
    return [
        {"event_id": f"{i}", "kind": "work", "ts": i, "task_id": f"t{i}", "seconds_spent": 500, **fields}
        for i in range(12)
    ]


def logins(kind, *spots):
    return [
        {
            "event_id": f"{i}",
            "kind": "login",
            "ts": i * HOUR,
            "network_type": kind,
            **({"location": s} if s else {}),
        }
        for i, s in enumerate(spots)
    ]


ALONE = {
    "ACCT_ANONYMOUS_NETWORK": {"events": logins("vpn", None, None, None)},
    "ACCT_IMPOSSIBLE_TRAVEL": {"events": logins("mobile", [36800, 10200], [40700, -74000])},
    "ACCT_IMPLAUSIBLE_SPEED": {"events": tasks(expected_seconds=9000)},
    "ACCT_MOSTLY_PASTED": {"events": tasks(pasted_permille=950)},
    "ACCT_LOW_QUALITY": {"events": tasks(quality_permille=200)},
    "ACCT_COPIED_ANSWERS": {
        "copied": [{"task_id": f"t{i}", "account_id": "b", "bands": 8} for i in range(3)]
    },
} | {
    f"ACCT_SHARED_{s.upper()}": {"shared": [{"signal": s, "value": "x", "others": 1, "accounts": ["b"]}]}
    for s in ("device", "document", "payout", "phone", "email")
}


@pytest.mark.parametrize("code", ALONE)
def test_every_signal_opens_a_case_by_itself(code):
    inputs = {"events": [], "shared": [], "copied": [], **ALONE[code]}
    result = CURRENT.evaluate(inputs, CURRENT.params)
    assert result["rule_codes"] == [code] and result["review_recommended"]
    strong = {"ACCT_SHARED_DOCUMENT", "ACCT_SHARED_PAYOUT", "ACCT_COPIED_ANSWERS"}
    assert result["severity"] == ("medium" if code in strong else "low")


def test_all_signals_together_are_critical():
    parts = list(ALONE.values())
    inputs = {k: [x for part in parts for x in part.get(k, [])] for k in ("events", "shared", "copied")}
    assert CURRENT.evaluate(inputs, CURRENT.params)["severity"] == "critical"


def test_circumstances_never_exceed_low_and_shared_ip_alone_is_ignored():
    ip = {"signal": "ip", "value": "x", "others": 5, "accounts": ["b"]}
    alone = CURRENT.evaluate({"events": [], "shared": [ip], "copied": []}, CURRENT.params)
    assert not alone["review_recommended"]
    events = logins("vpn", None, None, None, None) + logins("mobile", [36800, 10200], [40700, -74000])
    both = CURRENT.evaluate(
        {"events": events, "shared": [ip, {**ip, "signal": "device"}], "copied": []}, CURRENT.params
    )
    assert both["severity"] == "low" and both["score"] == 49


def test_copied_answers_blame_the_copier_even_if_the_original_arrives_late(service):
    t = service.tenant()

    def reworded(s):
        parts = s.split()
        parts[10], parts[50] = "totally", "different"
        return " ".join(parts)

    texts = {f"task-{i}": prose(i) for i in range(12)}
    send(t, [work("copier", k, 2, 20, answer=reworded(v)) for k, v in texts.items()])
    service.drain()
    assert "ACCT_COPIED_ANSWERS" not in codes(t, "copier")
    send(t, [work("author", k, 9, answer=v) for k, v in texts.items()])
    service.drain()
    assert {"ACCT_COPIED_ANSWERS", "ACCT_IMPLAUSIBLE_SPEED"} <= codes(t, "copier")
    assert codes(t, "author") == set()


def test_answer_similarity():
    a, words = prose(1), prose(1).split()
    same = lambda x, y: len(set(accounts.answer_bands(x)) & set(accounts.answer_bands(y)))  # noqa: E731
    assert same(a, a.upper() + "!!") == 8
    near = sum(same(prose(s), " ".join([*prose(s).split()[:-3], "x", "y", "z"])) >= 2 for s in range(100))
    far = sum(same(prose(s), prose(s + 1000)) >= 2 for s in range(300))
    assert near >= 95 and far == 0
    assert accounts.answer_bands(" ".join(words[:10])) == []


def test_impossible_travel_ignores_vpn_exits():
    def run(kind):
        events = [
            {"event_id": str(i), "kind": "login", "ts": i * HOUR, "network_type": kind, "location": loc}
            for i, loc in enumerate(([36800, 10200], [40700, -74000], [36800, 10200]))
        ]
        return RULES.evaluate({"events": events, "shared": [], "copied": []}, RULES.params)["rule_codes"]

    assert run("residential") == ["ACCT_IMPOSSIBLE_TRAVEL"]
    assert "ACCT_IMPOSSIBLE_TRAVEL" not in run("vpn")


def test_no_network_or_device_combination_opens_a_case():
    shared = [{"signal": s, "value": "x", "others": 5, "accounts": ["b"]} for s in ("ip", "device")]
    spots = ([36800, 10200], [40700, -74000])
    events = [
        {
            "event_id": f"{i}",
            "kind": "login",
            "ts": i * HOUR,
            "network_type": kind,
            "location": spots[i // 2 % 2],
        }
        for i, kind in enumerate(["vpn", "residential"] * 12)
    ]
    result = RULES.evaluate({"events": events, "shared": shared, "copied": []}, RULES.params)
    assert len(result["rule_codes"]) == 4
    assert result["score"] == 49 and not result["review_recommended"]


def test_raw_identifiers_and_answers_are_never_stored(service, caplog):
    t = service.tenant()
    raw = {
        "ip": "81.2.69.77",
        "device_id": "DEVICE-RAW-77",
        "payout": "TN5910006035",
        "document": "PASSPORT-X77",
        "phone": "+21655123477",
        "email": "Real.Person@mail.test",
        "answer": prose(5),
    }
    send(
        t,
        [
            login("p", ip=raw["ip"], device_id=raw["device_id"]),
            work("p", "t1", answer=raw["answer"]),
            ev("p", "identity", **{k: raw[k] for k in ("payout", "document", "phone", "email")}),
            {**ev("p", "identity", phone=raw["phone"]), "surprise": raw["email"]},
            {"phone": raw["phone"]},
        ],
    )
    service.drain()
    for table in (
        "account_events",
        "account_links",
        "account_cases",
        "dead_letters",
        "audit_log",
        "idempotency_keys",
    ):
        stored = repr(t.rows(f"SELECT * FROM {table} WHERE tenant_id = :tenant_id"))
        for name, value in raw.items():
            assert value.lower() not in stored.lower(), (table, name)
    assert len(t.call("GET", "/v1/dead-letters").json()["items"]) == 2


def test_hashes_cannot_be_joined_across_tenants(service):
    a, b = service.tenant(), service.tenant()
    for t in (a, b):
        send(t, [ev("x", "identity", phone="+21655123477")])
    q = "SELECT value_hash FROM account_links WHERE tenant_id = :tenant_id"
    assert a.rows(q)[0]["value_hash"] != b.rows(q)[0]["value_hash"]
    same = {
        accounts.keyed("p", "t", "phone", accounts._normal("phone", v))
        for v in ("+216 55 123 477", "00216-55123477")
    }
    assert len(same) == 1


def duplicate_pair(t, a="a1", b="a2"):
    send(t, [ev(a, "identity", payout="SAME-1"), ev(b, "identity", payout="SAME-1")])
    t.service.drain()
    return next(c for c in cases(t, "open") if c["account_id"] == a)


def test_review_dismissal_sticks_until_facts_change(service):
    t = service.tenant()
    case = duplicate_pair(t)
    path = f"/v1/account-cases/{case['case_id']}/review"
    body = {"decision": "dismissed", "note": "siblings, verified by support"}
    assert t.call("POST", path, "read", json=body).status_code == 403
    assert t.call("POST", path, "admin", json=body).json()["status"] == "dismissed"
    assert t.call("POST", path, "admin", json=body).status_code == 409
    send(t, [login("a1")])
    service.drain()
    assert not [c for c in cases(t, "open") if c["account_id"] == "a1"]
    send(t, [ev("a3", "identity", payout="SAME-1")])
    service.drain()
    assert [c for c in cases(t, "open") if c["account_id"] == "a1"]


def test_replay_and_tampering(service):
    t = service.tenant()
    case = duplicate_pair(t)
    path = f"/v1/account-cases/{case['case_id']}/replay"
    send(t, [login("a1") for _ in range(5)])
    service.drain()
    assert t.call("POST", path).json()["match"]
    with service.db.tenant_tx(t.tenant_id) as tx:
        tx.run(
            "UPDATE account_cases SET inputs = REPLACE(inputs, :a, :b) WHERE tenant_id = :tenant_id",
            a='"others":1',
            b='"others":2',
        )
    assert not t.call("POST", path).json()["match"]


def test_isolation(service):
    a, b = service.tenant(), service.tenant()
    case = duplicate_pair(a)
    send(b, [ev("b1", "identity", payout="SAME-1")])
    service.drain()
    assert cases(b) == [] and b.call("GET", "/v1/accounts/b1").json()["linked_accounts"] == []
    assert b.call("GET", f"/v1/account-cases/{case['case_id']}").status_code == 404
    assert b.call("POST", f"/v1/account-cases/{case['case_id']}/replay").status_code == 404
    review = {"decision": "dismissed", "note": "not my case at all"}
    assert (
        b.call("POST", f"/v1/account-cases/{case['case_id']}/review", "admin", json=review).status_code == 404
    )
    assert (
        b.call("GET", "/v1/accounts/a1").status_code
        == b.call("DELETE", "/v1/accounts/a1", "admin").status_code
        == 404
    )
    if not service.db.is_sqlite:
        for table in ("account_events", "account_links", "accounts", "account_cases"):
            with service.db.tenant_tx(b.tenant_id) as tx:
                assert {r[0] for r in tx._conn.execute(text(f"SELECT tenant_id FROM {table}"))} <= {
                    b.tenant_id
                }
            with service.db.system_tx() as tx:
                assert tx._conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0


def test_erasure(service):
    t = service.tenant()
    duplicate_pair(t)
    assert t.call("DELETE", "/v1/accounts/a1", "admin").status_code == 204
    for table in ("account_events", "account_links", "accounts", "account_cases", "account_queue"):
        assert not t.rows(f"SELECT 1 AS x FROM {table} WHERE tenant_id = :tenant_id AND account_id = 'a1'")
    assert t.call("GET", "/v1/accounts/a1").status_code == 404


def test_idempotent_and_keys_are_not_shared_between_endpoints(service):
    t = service.tenant()
    batch = [login("a")]
    assert send(t, batch, "acct-retry-1") == send(t, batch, "acct-retry-1")
    assert t.send(batch, "acct-retry-1").status_code == 409


def test_failure_is_retried_then_reported(service, monkeypatch):
    t = service.tenant()
    send(t, [login("a")])
    real = worker.now_us
    skew = iter(range(0, 10**9, 1000))
    monkeypatch.setattr(worker, "now_us", lambda: real() + next(skew) * US)
    monkeypatch.setattr(worker.accounts, "evaluate_account", lambda *_: 1 / 0)
    for _ in range(20):
        service.worker.run_once()
    assert t.call("GET", "/v1/pipeline").json()["accounts_failed"] == 1
    monkeypatch.undo()
    send(t, [login("a")])  # new data gives it another chance
    service.drain()
    assert t.call("GET", "/v1/pipeline").json()["accounts_failed"] == 0


def test_published_account_rules_are_frozen():
    """If this fails you edited a published rule set. Add a new version instead."""
    assert CURRENT.digest == "6e6add26b89daa404cbddbadd10d961d42beb7e3a6a35fe98edbd726361500a2"
    assert RULES.digest == "3e8f6d9fcf415cea4c591034c559eee36815a21756a0fff85f81d17c15805226"
    inputs = {
        "account_id": "a",
        "copied": [],
        "shared": [{"signal": "payout", "value": "x", "others": 1, "accounts": ["b"]}],
        "events": [json.loads('{"event_id":"1","kind":"login","ts":1,"network_type":"vpn"}')],
    }
    assert (
        accounts.decide(RULES, inputs)[1]
        == "d03a94e99f75b89ba1b2b6dbaa8566ae84f3d33c555aa21e91afe0c5831d521d"
    )
