"""Evaluates one host window inside a transaction, and replays stored decisions."""

import fnmatch
import json
import uuid
from typing import Any

from . import audit
from .db import Row, Tx
from .detection import baseline as bl
from .detection import rulesets
from .schemas import SEVERITY_RANK
from .telemetry import ALERTS
from .util import canonical, digest, now_us

MAX_WINDOW_EVENTS = 20_000


class InputsExpired(Exception):
    pass


def decide(
    rule_set: rulesets.RuleSet, host_id: str, start: int, end: int, rows: list[Row], baseline: dict[str, Any]
) -> tuple[str, str, list[dict[str, Any]]]:
    """Returns (input_hash, decision_hash, alerts). Shared by the worker and by replay."""
    ordered = sorted(rows, key=lambda r: (r["ts"], r["event_id"]))
    identity = {"rule_set": rule_set.version, "rule_set_digest": rule_set.digest}
    input_hash = digest(
        {
            **identity,
            "host_id": host_id,
            "window": [start, end],
            "baseline": baseline,
            "events": [[r["event_id"], digest(json.loads(r["payload"]))] for r in ordered],
        }
    )
    alerts = rule_set.evaluate([json.loads(r["payload"]) for r in ordered], baseline, rule_set.params)
    return input_hash, digest({**identity, "input_hash": input_hash, "alerts": alerts}), alerts


def evaluate_window(tx: Tx, host_id: str, bucket: int, request_id: str, version: str, worker_id: str) -> str:
    rule_set = rulesets.get(version)
    end, now = bucket + bl.BUCKET_US, now_us()
    start = end - bl.WINDOW_US
    rows = tx.all(
        "SELECT event_id, ts, payload FROM events WHERE tenant_id = :tenant_id AND host_id = :h"
        " AND ts >= :s AND ts < :e ORDER BY ts, event_id LIMIT :n",
        h=host_id,
        s=start,
        e=end,
        n=MAX_WINDOW_EVENTS + 1,
    )
    truncated = len(rows) > MAX_WINDOW_EVENTS
    rows = rows[:MAX_WINDOW_EVENTS]
    history = tx.all(
        "SELECT bucket_start, summary FROM host_buckets WHERE tenant_id = :tenant_id AND host_id = :h"
        " AND bucket_start >= :from_ AND bucket_start < :s AND summary IS NOT NULL",
        h=host_id,
        from_=start - bl.LOOKBACK_US,
        s=start,
    )
    baseline = bl.build(((r["bucket_start"], json.loads(r["summary"])) for r in history), start)
    input_hash, decision_hash, alerts = decide(rule_set, host_id, start, end, rows, baseline)

    previous = tx.all(
        "SELECT alert_id, status, status_reason, decision_hash, detail FROM alerts WHERE tenant_id = :tenant_id"
        " AND host_id = :h AND window_end = :e AND status <> 'superseded'",
        h=host_id,
        e=end,
    )
    unchanged = bool(previous) and all(p["decision_hash"] == decision_hash for p in previous)
    tainted: set[str] = set()
    if unchanged:
        tainted = {
            e
            for p in previous
            if not (p["status_reason"] or "").startswith("rule:")
            for e in json.loads(p["detail"])["entities"]
        }
    else:
        if previous:
            tx.run(
                "UPDATE alerts SET status = 'superseded', status_reason = :why WHERE tenant_id = :tenant_id"
                " AND host_id = :h AND window_end = :e AND status <> 'superseded'",
                why=f"re-evaluated:{decision_hash}",
                h=host_id,
                e=end,
            )
        if alerts:
            tx.run(
                "INSERT INTO decision_inputs (tenant_id, input_hash, host_id, window_start, window_end, event_ids,"
                " baseline, created_at) VALUES (:tenant_id, :i, :h, :s, :e, :ids, :b, :now)"
                " ON CONFLICT (tenant_id, input_hash) DO NOTHING",
                i=input_hash,
                h=host_id,
                s=start,
                e=end,
                ids=canonical([r["event_id"] for r in rows]),
                b=canonical(baseline),
                now=now,
            )
        rules = _active_suppressions(tx, now) if alerts else []
        written = []
        for alert in alerts:
            status, reason = _disposition(tx, rules, host_id, end, alert, rule_set.params["cooldown_us"])
            alert_id = str(uuid.uuid4())
            tx.run(
                "INSERT INTO alerts (tenant_id, alert_id, host_id, window_start, window_end, created_at, status,"
                " status_reason, severity, severity_rank, score, dedup_key, rule_set_version, rule_set_digest,"
                " input_hash, decision_hash, detail, request_id) VALUES (:tenant_id, :alert_id, :h, :s, :e, :now,"
                " :status, :reason, :severity, :rank, :score, :dedup, :version, :rs_digest, :input_hash,"
                " :decision_hash, :detail, :request_id)",
                alert_id=alert_id,
                h=host_id,
                s=start,
                e=end,
                now=now,
                status=status,
                reason=reason,
                severity=alert["severity"],
                rank=SEVERITY_RANK[alert["severity"]],
                score=alert["score"],
                dedup=alert["primary_entity"],
                version=rule_set.version,
                rs_digest=rule_set.digest,
                input_hash=input_hash,
                decision_hash=decision_hash,
                request_id=request_id,
                detail=canonical({**alert, "window_truncated": truncated}),
            )
            ALERTS.labels(alert["severity"], status).inc()
            written.append(alert_id)
            if not (reason or "").startswith("rule:"):
                tainted = tainted | set(alert["entities"])
        if alerts or previous:
            audit.append(
                tx,
                actor=f"worker:{worker_id}",
                action="alerts.write",
                endpoint="worker",
                ip="-",
                request_id=request_id,
                record_count=len(written),
                decision_hash=decision_hash,
                detail={
                    "host_id": host_id,
                    "window_end": end,
                    "alert_ids": written,
                    "superseded": sorted(p["alert_id"] for p in previous),
                },
            )

    in_bucket = [json.loads(r["payload"]) for r in rows if r["ts"] >= bucket]
    tx.run(
        "UPDATE host_buckets SET state = 'done', attempts = 0, last_error = NULL, evaluated_at = :now,"
        " decision_hash = :d, summary = :summary WHERE tenant_id = :tenant_id AND host_id = :h AND bucket_start = :b",
        now=now,
        d=decision_hash,
        summary=canonical(bl.summarize(in_bucket, tainted)),
        h=host_id,
        b=bucket,
    )
    tx.run(
        "INSERT INTO baselines (tenant_id, host_id, as_of, updated_at, snapshot) VALUES (:tenant_id, :h, :s, :now, :b)"
        " ON CONFLICT (tenant_id, host_id) DO UPDATE SET as_of = excluded.as_of, updated_at = excluded.updated_at,"
        " snapshot = excluded.snapshot WHERE excluded.as_of >= baselines.as_of",
        h=host_id,
        s=start,
        now=now,
        b=canonical(baseline),
    )
    return decision_hash


def _active_suppressions(tx: Tx, now: int) -> list[Row]:
    return tx.all(
        "SELECT * FROM suppressions WHERE tenant_id = :tenant_id AND revoked_at IS NULL AND expires_at > :now"
        " ORDER BY created_at, suppression_id",
        now=now,
    )


def _disposition(
    tx: Tx, rules: list[Row], host_id: str, end: int, alert: dict[str, Any], cooldown: int
) -> tuple[str, str | None]:
    """Suppressed alerts are still stored, with the reason, so nothing disappears silently."""
    rank = SEVERITY_RANK[alert["severity"]]
    for rule in rules:
        codes = set(json.loads(rule["rule_codes"])) if rule["rule_codes"] else None
        if (
            rank <= rule["max_severity_rank"]
            and (not rule["host_pattern"] or fnmatch.fnmatchcase(host_id, rule["host_pattern"]))
            and (
                not rule["entity_pattern"]
                or any(fnmatch.fnmatchcase(e, rule["entity_pattern"]) for e in alert["entities"])
            )
            and (codes is None or set(alert["rule_codes"]) <= codes)
        ):
            return "suppressed", f"rule:{rule['suppression_id']}"
    recent = tx.one(
        "SELECT alert_id FROM alerts WHERE tenant_id = :tenant_id AND host_id = :h AND dedup_key = :k"
        " AND status = 'open' AND window_end < :e AND window_end > :since AND severity_rank >= :rank"
        " ORDER BY window_end DESC LIMIT 1",
        h=host_id,
        k=alert["primary_entity"],
        e=end,
        since=end - cooldown,
        rank=rank,
    )
    return ("suppressed", f"cooldown:{recent['alert_id']}") if recent else ("open", None)


def replay(tx: Tx, alert: Row) -> dict[str, Any]:
    """Recompute an alert from its stored inputs with the rule set that produced it."""
    inputs = tx.one(
        "SELECT * FROM decision_inputs WHERE tenant_id = :tenant_id AND input_hash = :i",
        i=alert["input_hash"],
    )
    if not inputs:
        raise InputsExpired
    ids = json.loads(inputs["event_ids"])
    rows = tx.in_list(
        "SELECT event_id, ts, payload FROM events WHERE tenant_id = :tenant_id AND {in}", "event_id", ids
    )
    if len(rows) != len(ids):
        raise InputsExpired
    rule_set = rulesets.get(alert["rule_set_version"])
    input_hash, decision_hash, _ = decide(
        rule_set,
        inputs["host_id"],
        inputs["window_start"],
        inputs["window_end"],
        rows,
        json.loads(inputs["baseline"]),
    )
    return {
        "alert_id": alert["alert_id"],
        "rule_set_version": rule_set.version,
        "rule_set_unchanged": rule_set.digest == alert["rule_set_digest"],
        "inputs_unchanged": input_hash == alert["input_hash"],
        "stored_decision_hash": alert["decision_hash"],
        "replayed_decision_hash": decision_hash,
        "match": decision_hash == alert["decision_hash"],
        "event_count": len(rows),
    }
