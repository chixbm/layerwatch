"""Batch parsing, quarantine and atomic persistence."""

import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from .config import Settings
from .db import Tx
from .detection.baseline import BUCKET_US, WINDOW_BUCKETS, bucket_of
from .redaction import oversized, redact
from .schemas import EVENT_ADAPTER, KNOWN_FIELDS
from .util import DAY_US, HOUR_US, US, canonical, digest, now_us, sha256

_EVENT_COLUMNS = (
    "event_id",
    "host_id",
    "layer",
    "ts",
    "received_at",
    "payload",
    "payload_hash",
    "request_id",
)


class BadBatch(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class Conflict(Exception):
    pass


class QueueFull(Exception):
    pass


@dataclass
class Rejected:
    index: int
    reason: str
    errors: list[dict[str, Any]]
    raw: bytes
    redacted: str | None = None


@dataclass
class Parsed:
    received: int = 0
    events: list[dict[str, Any]] = field(default_factory=list)
    rejected: list[Rejected] = field(default_factory=list)


def _no_constants(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate object key")
    return out


def _loads(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_no_constants, object_pairs_hook=_unique)
    except RecursionError:
        raise ValueError("nesting too deep") from None


def _split(raw: bytes, content_type: str, limit: int) -> list[tuple[bytes, Any, str | None]]:
    kind = content_type.split(";")[0].strip().lower()
    items: list[tuple[bytes, Any, str | None]] = []
    if kind in ("application/x-ndjson", "application/jsonl", "application/x-jsonlines"):
        lines = [line for line in raw.split(b"\n") if line.strip()]
        if len(lines) > limit:
            raise BadBatch(413, f"more than {limit} records")
        for line in lines:
            try:
                items.append((line, _loads(line), None))
            except ValueError:  # the parser's message can quote input, so it is not kept
                items.append((line, None, "not a valid JSON document"))
    elif kind == "application/json":
        try:
            body = _loads(raw)
        except ValueError:
            raise BadBatch(400, "body is not valid JSON") from None
        records = body.get("records") if isinstance(body, dict) and set(body) == {"records"} else body
        if not isinstance(records, list):
            raise BadBatch(400, 'expected a JSON array or {"records": [...]}')
        if len(records) > limit:
            raise BadBatch(413, f"more than {limit} records")
        items = [(json.dumps(r).encode(), r, None) for r in records]
    else:
        raise BadBatch(415, "use application/json or application/x-ndjson")
    if not items:
        raise BadBatch(400, "batch has no records")
    return items


def _quarantine_view(record: Any) -> str | None:
    """What a dead letter may keep: known fields, redacted. Values of unknown fields could be
    anything, including secrets under names we do not recognise, so only their type is kept."""
    if not isinstance(record, dict):
        return None

    def keep(key: str, value: Any) -> Any:
        scalar = not isinstance(value, dict | list)
        if key == "attributes" and isinstance(value, dict):
            return {
                k: v if not isinstance(v, dict | list) else f"[{type(v).__name__}]" for k, v in value.items()
            }
        return value if key in KNOWN_FIELDS and scalar else f"[{type(value).__name__}]"

    return canonical(redact({k: keep(k, v) for k, v in record.items()}))[:16384]


def read_telemetry(record: Any) -> dict[str, Any]:
    return EVENT_ADAPTER.validate_json(canonical(redact(record))).stored()


def parse(
    raw: bytes,
    content_type: str,
    settings: Settings,
    read: Callable[[Any], dict[str, Any]] = read_telemetry,
    keep_content: bool = True,
) -> Parsed:
    parsed, now = Parsed(), now_us()
    for index, (source, record, problem) in enumerate(_split(raw, content_type, settings.max_batch_records)):
        parsed.received += 1
        problem = problem or oversized(record)
        if problem:
            parsed.rejected.append(Rejected(index, "unparseable", [{"message": problem}], source))
            continue
        view = None
        try:
            view = _quarantine_view(record) if keep_content else None
            event = read(record)
            canonical(event)
        except ValidationError as exc:
            errors = [
                {"field": ".".join(str(p)[:64] for p in e["loc"])[:256], "type": e["type"]}
                for e in exc.errors(include_input=False, include_url=False, include_context=False)[:20]
            ]
            parsed.rejected.append(Rejected(index, "schema", errors, source, view))
            continue
        except ValueError:
            parsed.rejected.append(Rejected(index, "schema", [{"message": "number out of range"}], source))
            continue
        if (
            not now - settings.max_event_age_days * DAY_US
            <= event["ts"]
            <= now + settings.max_future_skew_seconds * US
        ):
            parsed.rejected.append(Rejected(index, "timestamp_out_of_range", [{"field": "ts"}], source, view))
            continue
        parsed.events.append(event)
    return parsed


def claim_idempotency(tx: Tx, key: str, request_hash: str, ttl_hours: int) -> dict[str, Any] | None:
    """Returns the stored response of a completed request. A concurrent duplicate blocks here until
    the first one commits, because both insert the same primary key."""
    now = now_us()
    tx.run(
        "DELETE FROM idempotency_keys WHERE tenant_id = :tenant_id AND idem_key = :k AND created_at < :old",
        k=key,
        old=now - ttl_hours * HOUR_US,
    )
    inserted = tx.run(
        "INSERT INTO idempotency_keys (tenant_id, idem_key, request_hash, created_at)"
        " VALUES (:tenant_id, :k, :h, :now) ON CONFLICT (tenant_id, idem_key) DO NOTHING",
        k=key,
        h=request_hash,
        now=now,
    )
    if inserted:
        return None
    row = tx.one(
        "SELECT request_hash, response FROM idempotency_keys WHERE tenant_id = :tenant_id AND idem_key = :k",
        k=key,
    )
    if not row or row["request_hash"] != request_hash or row["response"] is None:
        raise Conflict("this Idempotency-Key was used with a different body")
    return json.loads(row["response"])


def insert_events(
    tx: Tx, table: str, columns: Sequence[str], events: list[dict[str, Any]], request_id: str
) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]]]:
    """Returns (new events, duplicate count, events whose id is taken by different content)."""
    now = now_us()
    rows: dict[str, dict[str, Any]] = {}
    by_id: dict[str, dict[str, Any]] = {}
    duplicates, conflicts = 0, []
    for event in events:
        ident = event["event_id"]
        row = {
            **event,
            "received_at": now,
            "payload": canonical(event),
            "payload_hash": digest(event),
            "request_id": request_id,
        }
        if ident not in rows:
            rows[ident], by_id[ident] = row, event
        elif rows[ident]["payload_hash"] == row["payload_hash"]:
            duplicates += 1
        else:
            conflicts.append(event)

    # ON CONFLICT waits for a concurrent insert of the same id. Sorted order means two overlapping
    # batches always lock ids in the same sequence, so they cannot deadlock.
    ordered = sorted(rows)
    inserted: set[str] = set()
    for i in range(0, len(ordered), 200):
        chunk = [rows[ident] for ident in ordered[i : i + 200]]
        values = ", ".join(
            f"(:tenant_id, {', '.join(f':{c}{n}' for c in columns)})" for n in range(len(chunk))
        )
        inserted.update(
            r["event_id"]
            for r in tx.all(
                f"INSERT INTO {table} (tenant_id, {', '.join(columns)}) VALUES {values}"
                " ON CONFLICT (tenant_id, event_id) DO NOTHING RETURNING event_id",
                **{f"{c}{n}": row[c] for n, row in enumerate(chunk) for c in columns},
            )
        )
    existing = [ident for ident in ordered if ident not in inserted]
    known = {
        r["event_id"]: r["payload_hash"]
        for r in tx.in_list(
            f"SELECT event_id, payload_hash FROM {table} WHERE tenant_id = :tenant_id AND {{in}}",
            "event_id",
            existing,
        )
    }
    for ident in existing:
        if known.get(ident) == rows[ident]["payload_hash"]:
            duplicates += 1
        else:
            conflicts.append(by_id[ident])
    return [by_id[ident] for ident in ordered if ident in inserted], duplicates, conflicts


def save_dead_letters(
    tx: Tx,
    rejected: list[Rejected],
    conflicts: list[dict[str, Any]],
    request_id: str,
    keep_content: bool = True,
) -> int:
    everything = rejected + [
        Rejected(
            -1,
            "event_id_conflict",
            [{"field": "event_id"}],
            canonical(e).encode(),
            canonical(e)[:16384] if keep_content else None,
        )
        for e in conflicts
    ]
    tx.many(
        "INSERT INTO dead_letters (tenant_id, dead_letter_id, created_at, request_id, record_index, reason, errors,"
        " raw_redacted, raw_sha256, raw_bytes) VALUES (:tenant_id, :id, :now, :request_id, :idx, :reason, :errors,"
        " :redacted, :sha, :size)",
        [
            {
                "id": str(uuid.uuid4()),
                "now": now_us(),
                "request_id": request_id,
                "idx": r.index,
                "reason": r.reason,
                "errors": canonical(r.errors),
                "redacted": r.redacted,
                "sha": sha256(r.raw),
                "size": len(r.raw),
            }
            for r in everything
        ],
    )
    return len(everything)


def store(tx: Tx, parsed: Parsed, request_id: str, settings: Settings) -> dict[str, int]:
    fresh, duplicates, conflicts = insert_events(tx, "events", _EVENT_COLUMNS, parsed.events, request_id)
    quarantined = save_dead_letters(tx, parsed.rejected, conflicts, request_id)
    windows = enqueue(tx, {(e["host_id"], bucket_of(e["ts"])) for e in fresh}, request_id, settings)
    return {
        "received": parsed.received,
        "accepted": len(fresh),
        "duplicates": duplicates,
        "quarantined": quarantined,
        "windows_queued": windows,
    }


def enqueue(tx: Tx, touched: set[tuple[str, int]], request_id: str, settings: Settings) -> int:
    """Mark windows for evaluation. Lock order everywhere is host_queue, then host_buckets."""
    if not touched:
        return 0
    pending = tx.one(
        "SELECT COUNT(*) AS n FROM host_buckets WHERE tenant_id = :tenant_id AND state = 'pending'"
    )
    if pending and pending["n"] + len(touched) > settings.max_pending_windows:
        raise QueueFull
    earliest = now_us() + settings.worker_debounce_seconds * US
    grace = settings.window_grace_seconds * US
    due = {(h, b): max(earliest, b + BUCKET_US + grace) for h, b in touched}
    first_due: dict[str, int] = {}
    for (host, _), when in due.items():
        first_due[host] = min(when, first_due.get(host, when))
    for host, when in sorted(first_due.items()):
        tx.run(
            "INSERT INTO host_queue (tenant_id, host_id, due_at) VALUES (:tenant_id, :h, :due)"
            " ON CONFLICT (tenant_id, host_id) DO UPDATE SET due_at ="
            " CASE WHEN excluded.due_at < host_queue.due_at THEN excluded.due_at ELSE host_queue.due_at END",
            h=host,
            due=when,
        )
    for (host, bucket), when in sorted(due.items()):
        tx.run(
            "INSERT INTO host_buckets (tenant_id, host_id, bucket_start, state, due_at, request_id)"
            " VALUES (:tenant_id, :h, :b, 'pending', :due, :r)"
            " ON CONFLICT (tenant_id, host_id, bucket_start) DO UPDATE SET state = 'pending', attempts = 0,"
            " due_at = excluded.due_at, request_id = excluded.request_id",
            h=host,
            b=bucket,
            due=when,
            r=request_id,
        )
        # Later windows overlap this bucket, so a late record re-opens the ones already evaluated.
        tx.run(
            "UPDATE host_buckets SET state = 'pending', attempts = 0, due_at = :due, request_id = :r"
            " WHERE tenant_id = :tenant_id AND host_id = :h AND state = 'done'"
            " AND bucket_start > :b AND bucket_start < :end",
            h=host,
            b=bucket,
            end=bucket + WINDOW_BUCKETS * BUCKET_US,
            due=when,
            r=request_id,
        )
    return len(touched)
