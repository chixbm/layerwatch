"""Account integrity: private storage of signals, evaluation into review cases, and replay."""

import hashlib
import hmac
import json
import re
import uuid
from typing import Any

from . import audit
from .config import Settings
from .db import Row, Tx
from .detection import rulesets
from .ingest import Parsed, insert_events, save_dead_letters
from .schemas import ACCOUNT_ADAPTER, SEVERITY_RANK
from .util import DAY_US, US, canonical, digest, now_us, to_us

LOOKBACK_US = 30 * DAY_US
MAX_EVENTS = 5000
MAX_SHARED = 50
_COLUMNS = ("event_id", "account_id", "kind", "ts", "received_at", "payload", "payload_hash", "request_id")
_BINS, _BAND = 32, 4


def keyed(pepper: str, tenant_id: str, signal: str, value: str) -> str:
    """Per-tenant keyed hash: equal values match inside a tenant, and mean nothing outside it. A plain
    hash would not do, since every phone number or IPv4 address can be guessed."""
    key = hashlib.sha256(f"account-signal\0{tenant_id}\0{pepper}".encode()).digest()
    return hmac.new(key, f"{signal}\0{value}".encode(), hashlib.sha256).hexdigest()[:40]


def _normal(signal: str, value: str) -> str:
    if signal == "phone":
        return re.sub(r"\D", "", value).lstrip("0")
    if signal == "email":
        local, _, domain = value.strip().lower().rpartition("@")
        return f"{local.split('+')[0]}@{domain}"
    if signal in ("payout", "document"):
        return re.sub(r"[\W_]", "", value).upper()
    return value


def answer_bands(text: str) -> list[str]:
    """Similarity signature (one-permutation MinHash over 4-word shingles). Rewording a few words
    leaves most bands equal. Short answers are skipped: they coincide by chance."""
    words = re.findall(r"\w+", text.lower())
    if len(words) < 20:
        return []
    bins: list[int | None] = [None] * _BINS
    for i in range(len(words) - 3):
        h = int.from_bytes(hashlib.blake2b(" ".join(words[i : i + 4]).encode(), digest_size=8).digest())
        slot, rest = h % _BINS, h // _BINS
        if bins[slot] is None or rest < bins[slot]:  # type: ignore[operator]
            bins[slot] = rest
    filled = [next(b for k in range(_BINS) if (b := bins[(i + k) % _BINS]) is not None) for i in range(_BINS)]
    return [f"{i // _BAND}:{filled[i : i + _BAND]}" for i in range(0, _BINS, _BAND)]


def reader(tenant_id: str, pepper: str) -> Any:
    """Turns a raw record into its storable form. Raw identifiers and answers do not leave this function."""

    def read(record: Any) -> dict[str, Any]:
        event = ACCOUNT_ADAPTER.validate_json(canonical(record))
        out: dict[str, Any] = {
            "event_id": event.event_id,
            "account_id": event.account_id,
            "kind": event.kind,
            "ts": to_us(event.ts),
        }

        def signal(name: str, value: str | None) -> None:
            if value is not None and (clean := _normal(name, value)):
                out.setdefault("signals", {})[name] = keyed(pepper, tenant_id, name, clean)

        if event.kind == "work":
            out |= event.model_dump(
                exclude_none=True,
                include={
                    "task_id",
                    "seconds_spent",
                    "expected_seconds",
                    "quality_permille",
                    "pasted_permille",
                },
            )
            bands = answer_bands(event.answer or "")
            if bands:
                out["bands"] = [keyed(pepper, tenant_id, "answer", f"{event.task_id}\0{b}") for b in bands]
        elif event.kind == "identity":
            for name in ("payout", "document", "phone", "email"):
                signal(name, getattr(event, name))
        else:
            out["network_type"] = event.network_type
            signal("ip", str(event.ip))
            signal("device", event.device_id)
            if event.latitude is not None and event.longitude is not None:
                # 0.1 degree, about 11 km: enough for travel speed, too coarse for an address.
                out["location"] = [round(event.latitude * 10) * 100, round(event.longitude * 10) * 100]
        return out

    return read


def store(tx: Tx, parsed: Parsed, request_id: str, settings: Settings) -> dict[str, int]:
    fresh, duplicates, conflicts = insert_events(tx, "account_events", _COLUMNS, parsed.events, request_id)
    quarantined = save_dead_letters(tx, parsed.rejected, conflicts, request_id, keep_content=False)
    links: dict[tuple[str, str, str], list[Any]] = {}
    for event in fresh:
        values = [(s, v, "") for s, v in event.get("signals", {}).items()]
        values += [("answer", v, event["task_id"]) for v in event.get("bands", [])]
        for name, value, ref in values:
            seen = links.setdefault((name, value, event["account_id"]), [ref, event["ts"], event["ts"]])
            seen[1], seen[2] = min(seen[1], event["ts"]), max(seen[2], event["ts"])
    tx.many(
        "INSERT INTO account_links (tenant_id, signal, value_hash, account_id, ref, first_seen, last_seen)"
        " VALUES (:tenant_id, :s, :v, :a, :ref, :first, :last)"
        " ON CONFLICT (tenant_id, signal, value_hash, account_id) DO UPDATE SET"
        " first_seen = CASE WHEN excluded.first_seen < account_links.first_seen THEN excluded.first_seen"
        " ELSE account_links.first_seen END,"
        " last_seen = CASE WHEN excluded.last_seen > account_links.last_seen THEN excluded.last_seen"
        " ELSE account_links.last_seen END",
        [
            {"s": s, "v": v, "a": a, "ref": ref, "first": first, "last": last}
            for (s, v, a), (ref, first, last) in sorted(links.items())
        ],
    )
    touched = sorted({e["account_id"] for e in fresh})
    enqueue(tx, touched, request_id, now_us() + settings.worker_debounce_seconds * US)
    return {
        "received": parsed.received,
        "accepted": len(fresh),
        "duplicates": duplicates,
        "quarantined": quarantined,
        "accounts_queued": len(touched),
    }


def enqueue(tx: Tx, account_ids: list[str], request_id: str, due: int) -> None:
    tx.many(
        "INSERT INTO account_queue (tenant_id, account_id, due_at, request_id) VALUES (:tenant_id, :a, :due, :r)"
        " ON CONFLICT (tenant_id, account_id) DO UPDATE SET due_at = excluded.due_at, attempts = 0,"
        " request_id = excluded.request_id",
        [{"a": a, "due": due, "r": request_id} for a in sorted(account_ids)],
    )


def _snapshot(tx: Tx, account_id: str) -> dict[str, Any]:
    newest = tx.one(
        "SELECT MAX(ts) AS ts FROM account_events WHERE tenant_id = :tenant_id AND account_id = :a",
        a=account_id,
    )
    since = ((newest["ts"] if newest else None) or 0) - LOOKBACK_US
    rows = tx.all(
        "SELECT payload FROM account_events WHERE tenant_id = :tenant_id AND account_id = :a AND ts >= :since"
        " ORDER BY ts DESC, event_id DESC LIMIT :n",
        a=account_id,
        since=since,
        n=MAX_EVENTS,
    )
    events = [
        {k: v for k, v in json.loads(r["payload"]).items() if k not in ("signals", "bands")}
        for r in reversed(rows)
    ]
    # Counted first, so one address used by thousands of accounts does not load thousands of rows.
    values = tx.all(
        "SELECT m.signal, m.value_hash, COUNT(*) AS n FROM account_links m JOIN account_links o"
        " ON o.tenant_id = m.tenant_id AND o.signal = m.signal AND o.value_hash = m.value_hash"
        " AND o.account_id <> m.account_id WHERE m.tenant_id = :tenant_id AND m.account_id = :a AND m.signal <> 'answer'"
        " GROUP BY m.signal, m.value_hash ORDER BY m.signal, m.value_hash",
        a=account_id,
    )
    shared = []
    for v in values:
        others = tx.all(
            "SELECT account_id FROM account_links WHERE tenant_id = :tenant_id AND signal = :s AND value_hash = :v"
            " AND account_id <> :a ORDER BY account_id LIMIT :n",
            s=v["signal"],
            v=v["value_hash"],
            a=account_id,
            n=MAX_SHARED,
        )
        shared.append(
            {
                "signal": v["signal"],
                "value": v["value_hash"][:12],
                "others": v["n"],
                "accounts": [o["account_id"] for o in others],
            }
        )
    copied = tx.all(
        "SELECT m.ref AS task_id, o.account_id AS account_id, COUNT(*) AS bands FROM account_links m JOIN account_links o"
        " ON o.tenant_id = m.tenant_id AND o.signal = m.signal AND o.value_hash = m.value_hash"
        " AND o.account_id <> m.account_id WHERE m.tenant_id = :tenant_id AND m.account_id = :a AND m.signal = 'answer'"
        " AND (o.first_seen < m.first_seen OR (o.first_seen = m.first_seen AND o.account_id < m.account_id)) GROUP BY m.ref, o.account_id HAVING COUNT(*) >= 2"
        " ORDER BY m.ref, o.account_id LIMIT 500",
        a=account_id,
    )
    return {"account_id": account_id, "events": events, "shared": shared, "copied": [dict(c) for c in copied]}


def decide(rule_set: rulesets.RuleSet, inputs: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    identity = {"rule_set": rule_set.version, "rule_set_digest": rule_set.digest}
    input_hash = digest({**identity, "inputs": inputs})
    result = rule_set.evaluate(inputs, rule_set.params)
    return input_hash, digest({**identity, "input_hash": input_hash, "result": result}), result


def evaluate_account(tx: Tx, account_id: str, request_id: str, version: str, worker_id: str) -> list[str]:
    """Returns the accounts this one is linked to."""
    rule_set = rulesets.get_account(version)
    inputs = _snapshot(tx, account_id)
    if not inputs["events"]:
        return []
    input_hash, decision_hash, result = decide(rule_set, inputs)
    now = now_us()
    # A case is about these facts. More logins with the same facts must not raise it again, and a
    # reviewer's dismissal stands until the facts change.
    material = digest([result["rule_codes"], result["severity"], result["linked_accounts"]])
    latest = tx.one(
        "SELECT case_id, status, material_hash FROM account_cases WHERE tenant_id = :tenant_id"
        " AND account_id = :a AND status <> 'superseded' ORDER BY created_at DESC, case_id DESC LIMIT 1",
        a=account_id,
    )
    if result["review_recommended"] and (not latest or latest["material_hash"] != material):
        if latest and latest["status"] == "open":
            tx.run(
                "UPDATE account_cases SET status = 'superseded' WHERE tenant_id = :tenant_id AND case_id = :c",
                c=latest["case_id"],
            )
        case_id = str(uuid.uuid4())
        tx.run(
            "INSERT INTO account_cases (tenant_id, case_id, account_id, created_at, status, severity, severity_rank, score,"
            " material_hash, rule_set_version, rule_set_digest, input_hash, decision_hash, inputs, detail, request_id)"
            " VALUES (:tenant_id, :c, :a, :now, 'open', :sev, :rank, :score, :m, :v, :rd, :ih, :dh, :inputs, :detail, :r)",
            c=case_id,
            a=account_id,
            now=now,
            sev=result["severity"],
            rank=SEVERITY_RANK[result["severity"]],
            score=result["score"],
            m=material,
            v=rule_set.version,
            rd=rule_set.digest,
            ih=input_hash,
            dh=decision_hash,
            inputs=canonical(inputs),
            detail=canonical(result),
            r=request_id,
        )
        audit.append(
            tx,
            actor=f"worker:{worker_id}",
            action="account_case.open",
            endpoint="worker",
            ip="-",
            request_id=request_id,
            record_count=1,
            decision_hash=decision_hash,
            detail={"case_id": case_id, "account_id": account_id},
        )
    tx.run(
        "INSERT INTO accounts (tenant_id, account_id, evaluated_at, score, decision_hash, linked)"
        " VALUES (:tenant_id, :a, :now, :s, :d, '[]') ON CONFLICT (tenant_id, account_id) DO UPDATE SET"
        " evaluated_at = excluded.evaluated_at, score = excluded.score, decision_hash = excluded.decision_hash",
        a=account_id,
        now=now,
        s=result["score"],
        d=decision_hash,
    )
    # Accounts that copied from this one are not evidence against it, but they need evaluating too.
    copiers = tx.all(
        "SELECT DISTINCT o.account_id FROM account_links m JOIN account_links o ON o.tenant_id = m.tenant_id"
        " AND o.signal = m.signal AND o.value_hash = m.value_hash AND o.account_id <> m.account_id"
        " WHERE m.tenant_id = :tenant_id AND m.account_id = :a AND m.signal = 'answer'"
        " AND o.first_seen >= m.first_seen ORDER BY o.account_id LIMIT 100",
        a=account_id,
    )
    return sorted({*result["linked_accounts"], *(c["account_id"] for c in copiers)})


def replay(case: Row) -> dict[str, Any]:
    rule_set = rulesets.get_account(case["rule_set_version"])
    input_hash, decision_hash, _ = decide(rule_set, json.loads(case["inputs"]))
    return {
        "case_id": case["case_id"],
        "rule_set_version": rule_set.version,
        "rule_set_unchanged": rule_set.digest == case["rule_set_digest"],
        "inputs_unchanged": input_hash == case["input_hash"],
        "stored_decision_hash": case["decision_hash"],
        "replayed_decision_hash": decision_hash,
        "match": decision_hash == case["decision_hash"],
    }


def erase(tx: Tx, account_id: str) -> int:
    """Everything held about one account, for a data-erasure request."""
    return sum(
        tx.run(f"DELETE FROM {table} WHERE tenant_id = :tenant_id AND account_id = :a", a=account_id)
        for table in ("account_queue", "account_events", "account_links", "account_cases", "accounts")
    )
