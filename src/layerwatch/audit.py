"""Per-tenant append-only audit log. Each entry's hash covers the previous one, so any edit, removal
or reorder breaks the chain. Plain SHA-256 lets a client recompute it; signed exports pin the head."""

from typing import Any

from .db import Row, Tx
from .util import canonical, digest, iso, now_us

GENESIS = "0" * 64
_FIELDS = (
    "tenant_id",
    "seq",
    "ts",
    "actor",
    "action",
    "endpoint",
    "ip",
    "request_id",
    "outcome",
    "record_count",
    "decision_hash",
    "detail",
    "prev_hash",
)


def append(
    tx: Tx,
    *,
    actor: str,
    action: str,
    endpoint: str,
    ip: str,
    request_id: str,
    outcome: str = "ok",
    record_count: int = 0,
    decision_hash: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    tx.run(
        "INSERT INTO audit_heads (tenant_id, seq, entry_hash) VALUES (:tenant_id, 0, :genesis)"
        " ON CONFLICT (tenant_id) DO NOTHING",
        genesis=GENESIS,
    )
    # Taking the head row lock serialises writers of one tenant.
    head = tx.one(
        "UPDATE audit_heads SET seq = seq + 1 WHERE tenant_id = :tenant_id RETURNING seq, entry_hash"
    )
    assert head
    entry = {
        "tenant_id": tx.tenant_id,
        "seq": head["seq"],
        "ts": now_us(),
        "actor": actor,
        "action": action,
        "endpoint": endpoint,
        "ip": ip,
        "request_id": request_id,
        "outcome": outcome,
        "record_count": record_count,
        "decision_hash": decision_hash,
        "detail": canonical(detail or {}),
        "prev_hash": head["entry_hash"],
    }
    entry_hash = digest(entry)
    tx.run(
        f"INSERT INTO audit_log ({', '.join(_FIELDS)}, entry_hash)"  # noqa: S608 - constant column names
        f" VALUES ({', '.join(':' + f for f in _FIELDS)}, :entry_hash)",
        **entry,
        entry_hash=entry_hash,
    )
    tx.run("UPDATE audit_heads SET entry_hash = :h WHERE tenant_id = :tenant_id", h=entry_hash)


def public(row: Row) -> dict[str, Any]:
    return {**{k: row[k] for k in (*_FIELDS, "entry_hash")}, "time": iso(row["ts"])}


def verify(tx: Tx) -> dict[str, Any]:
    head = tx.one("SELECT seq, entry_hash FROM audit_heads WHERE tenant_id = :tenant_id")
    expected, seq = GENESIS, 0
    while True:
        rows = tx.all(
            "SELECT * FROM audit_log WHERE tenant_id = :tenant_id AND seq > :seq ORDER BY seq LIMIT 1000",
            seq=seq,
        )
        if not rows:
            break
        for row in rows:
            body = {k: row[k] for k in _FIELDS}
            if row["seq"] != seq + 1 or row["prev_hash"] != expected or digest(body) != row["entry_hash"]:
                return {"valid": False, "entries": seq, "first_bad_seq": seq + 1, "head_hash": expected}
            seq, expected = row["seq"], row["entry_hash"]
    valid = head is None and seq == 0 or bool(head and head["seq"] == seq and head["entry_hash"] == expected)
    return {
        "valid": valid,
        "entries": seq,
        "first_bad_seq": None if valid else seq + 1,
        "head_hash": expected,
    }
