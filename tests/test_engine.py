"""Pure detection tests: no database, fixed timestamps."""

import random

import pytest
from scenarios import browsing, event, intrusion

from layerwatch import correlate, db
from layerwatch.detection import baseline as bl
from layerwatch.detection import rulesets
from layerwatch.redaction import redact, redact_text
from layerwatch.schemas import EVENT_ADAPTER
from layerwatch.util import MINUTE_US, US, canonical

START = 1_767_225_600_000_000  # 2026-01-01T00:00:00Z
RULES = rulesets.get("2026.12.1")
EMPTY = bl.build([], START)


def stored(events):
    return [EVENT_ADAPTER.validate_json(canonical(redact(e))).stored() for e in events]


def run(events, baseline=EMPTY):
    return RULES.evaluate(stored(events), baseline, RULES.params)


def codes(events, baseline=EMPTY, params=None):
    lowered = {**RULES.params, "alert_threshold": 1, **(params or {})}
    return {c for a in RULES.evaluate(stored(events), baseline, lowered) for c in a["rule_codes"]}


def beacon(period=60, jitter=0.0, n=30, seed=1, **fields):
    rng = random.Random(seed)
    ts, out = START, []
    for i in range(n):
        out.append(event("network", i, ts, dst_ip="45.77.1.2", dst_port=443, bytes_out=500, **fields))
        ts += int(period * US * (1 + rng.uniform(-jitter, jitter)))
    return out


def test_published_rule_set_is_frozen():
    """If this fails you edited a published rule set. Add a new version instead."""
    assert RULES.digest == "45f22a0d564c58f9429d8f8da37449b22762fab54b397ab13fce9d3269539bac"


def test_golden_decision():
    """Same input must give this hash forever, on every platform and database."""
    events = stored(intrusion(START, minutes=30) + browsing(START))
    rows = [{"event_id": e["event_id"], "ts": e["ts"], "payload": canonical(e)} for e in events]
    window = ("ws-1", START, START + bl.WINDOW_US)
    results = {
        correlate.decide(RULES, *window, random.Random(i).sample(rows, len(rows)), EMPTY)[1] for i in range(5)
    }
    assert results == {"289a0c10d2de8fdd5b7c5e06b40e8b74b65fc1240b0497bda1384cd5fcbc9756"}


@pytest.mark.parametrize("jitter", [0, 0.1, 0.3, 0.5])
def test_beacon_with_jitter(jitter):
    assert "NET_BEACON" in codes(beacon(jitter=jitter))


def test_random_traffic_is_rarely_a_beacon():
    hits = 0
    for seed in range(300):
        rng, ts, events = random.Random(seed), START, []
        for i in range(25):
            ts += int(rng.expovariate(1 / 120) * US)
            events.append(
                event("network", i, ts, dst_ip="45.77.1.2", dst_port=443, bytes_out=rng.randrange(9000))
            )
        hits += "NET_BEACON" in codes(events)
    assert hits <= 6  # 2 %


def test_one_layer_alone_is_never_high():
    alerts = run(beacon())
    assert all(a["severity"] == "medium" for a in alerts)


def test_dns_tunnel_and_dga():
    rng = random.Random(4)
    word = lambda n, a="abcdefghijklmnopqrstuvwxyz234567": "".join(rng.choice(a) for _ in range(n))  # noqa: E731
    tunnel = [
        event("dns", i, START + i * US, qname=f"{word(40)}.t.example.com", qtype="TXT") for i in range(60)
    ]
    assert {"DNS_TUNNEL", "DNS_TXT_VOLUME"} <= codes(tunnel)
    dga = [event("dns", i, START + i * US, qname=f"{word(14)}.net", rcode="NXDOMAIN") for i in range(30)]
    assert "DNS_DGA" in codes(dga)


def test_exfiltration_volume():
    big = [event("network", 1, START, dst_ip="45.77.1.2", dst_port=443, bytes_out=200 * 2**20, bytes_in=1000)]
    assert "NET_EGRESS_SPIKE" in codes(big)
    history = {**EMPTY, "buckets": 500, "bytes_out_per_bucket": 100 * 2**20}
    assert "NET_EGRESS_SPIKE" not in codes(big, history)


def test_familiar_beacon_is_discounted_and_history_decays():
    seen = {"events": 1, "bytes_out": 0, "seen": ["dst:45.77.1.2:443"]}
    recent = bl.build([(START - (i + 1) * bl.BUCKET_US, seen) for i in range(200)], START)
    old = bl.build([(START - bl.LOOKBACK_US + i * bl.BUCKET_US, seen) for i in range(200)], START)
    assert recent["weights"]["dst:45.77.1.2:443"] > 3 * old["weights"]["dst:45.77.1.2:443"]
    assert bl.build([(START, seen), (START - 8 * 24 * 60 * MINUTE_US, seen)], START)["buckets"] == 0
    assert run(beacon(), EMPTY) == run(beacon(), {**recent, "buckets": 10})  # immature baselines are ignored
    lowered = {**RULES.params, "alert_threshold": 1}
    score = lambda b: RULES.evaluate(stored(beacon()), b, lowered)[0]["score"]  # noqa: E731
    assert score(recent) < score(EMPTY) // 2


def test_unrelated_activity_is_not_linked_through_a_browser():
    """A busy browser touches everything; it must not glue a printer's bad certificate to a beacon."""
    noise = browsing(START)
    printer = [event("tls", 5000, START + US, dst_ip="45.90.0.9", self_signed=True, process_guid="chrome")]
    alerts = RULES.evaluate(
        stored(noise + printer + beacon(process_guid="chrome")), EMPTY, {**RULES.params, "alert_threshold": 1}
    )
    for alert in alerts:
        assert not {"ip:45.90.0.9", "ip:45.77.1.2"} <= set(alert["entities"])


def test_same_window_correlation_without_shared_ids():
    """Sensors that send no process GUID still correlate, at a lower weight."""
    linked = intrusion(START)
    loose = [{k: v for k, v in e.items() if not k.endswith("process_guid")} for e in linked]
    a, b = run(linked)[0], run(loose)[0]
    assert b["score_breakdown"]["same_window_layers"].get("host")
    assert b["score"] < a["score"]
    assert [f["layer"] for f in b["same_window_findings"]] == sorted(
        b["score_breakdown"]["same_window_layers"]
    )


def test_weak_pattern_does_not_borrow_from_an_explained_intrusion():
    odd = [{**e, "event_id": f"odd-{i}", "dst_ip": "93.184.1.1"} for i, e in enumerate(beacon())]
    primaries = [a["primary_entity"] for a in run(intrusion(START, minutes=30) + odd)]
    assert primaries[0] == "ip:45.77.1.2"
    assert all(
        not a["score_breakdown"]["same_window_layers"] for a in run(intrusion(START, minutes=30) + odd)[1:]
    )


@pytest.mark.parametrize(
    "text",
    [
        "Authorization: Bearer abcdefghijk.SECRET",
        "Cookie: sid=SECRET; b=SECRET",
        "curl -u bob:SECRET https://x",
        "mysql --password=SECRET",
        "mysql --password SECRET",
        "tool /password:SECRET",
        "https://bob:SECRET@host/",
        "https://h/?access_token=SECRET&x=1",
        "DB_PASSWORD='SECRET SECRET' run",
        'x "api_key": "SECRET"',
        "eyJhbGciOi.eyJzdWIiOi.SECRET",
        "-----BEGIN RSA PRIVATE KEY-----\nSECRET",
        "powershell -enc SECRETSECRETSECRETSECRET",
        'curl -H "X-Api-Key: SECRET" h',
        "aws_secret_access_key = SECRET",
    ],
)
def test_redaction_patterns(text):
    assert "SECRET" not in redact_text(text), redact_text(text)


@pytest.mark.parametrize(
    "text",
    [
        "powershell.exe -ExecutionPolicy Bypass -File C:/jobs/run.ps1",
        "ssh -p 22 host",
        "chrome.exe --type=renderer --lang=en",
        "python author.py --passes 3",
    ],
)
def test_redaction_leaves_ordinary_commands(text):
    assert redact_text(text) == text


def test_redaction_is_fast_on_hostile_input():
    import time

    begin = time.perf_counter()
    for piece in (
        "eyJ",
        "-",
        "://a",
        "password",
        "a_",
        "-u ",
        "Bearer ",
        "-----BEGIN ",
        "--token ",
        '"',
        " -enc ",
    ):
        redact_text((piece * 8192)[:8192])
    assert time.perf_counter() - begin < 2


def test_migrations_rerun_cleanly_and_detect_edits(tmp_path):
    database = db.Database(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")
    assert database.problems
    assert database.migrate() == ["0001_schema", "0002_guards", "0003_accounts"]
    assert database.migrate() == [] and database.problems() == []
    with database.engine.begin() as conn:
        conn.exec_driver_sql("UPDATE schema_migrations SET checksum = 'x' WHERE version = '0001_schema'")
    with pytest.raises(RuntimeError, match="changed"):
        database.migrate()
    database.dispose()
