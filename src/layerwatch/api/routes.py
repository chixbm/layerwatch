import json
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Header, HTTPException, Path, Query, Request, Response
from starlette.concurrency import run_in_threadpool

from .. import audit, auth, correlate, ratelimit
from .. import ingest as ingestion
from ..db import Row
from ..schemas import (
    SEVERITY_RANK,
    ExportRequest,
    IngestResult,
    KeyCreate,
    KeyRotate,
    Severity,
    SuppressionCreate,
)
from ..telemetry import RECORDS
from ..util import DAY_US, canonical, decode_cursor, digest, encode_cursor, iso, now_us, sha256, to_us
from .deps import Admin, AnyKey, Caller, Ingest, Read

router = APIRouter(prefix="/v1")
Limit = Annotated[int, Query(ge=1, le=200)]
Cursor = Annotated[str | None, Query(max_length=512)]
Id = Annotated[uuid.UUID, Path()]
Host = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,127}$")]
MAX_EXPORT_ALERTS = 5000


def _missing() -> HTTPException:
    # Identical for "does not exist" and "belongs to another tenant".
    return HTTPException(404, "not found")


def _after(cursor: str | None) -> dict[str, Any]:
    """Keyset pagination, newest first."""
    try:
        ts, ident = decode_cursor(cursor) if cursor else (2**62, "")
    except ValueError:
        raise HTTPException(422, "invalid cursor") from None
    return {"c_ts": ts, "c_id": ident}


def _page(rows: list[Row], limit: int, view: Any, id_column: str) -> dict[str, Any]:
    more = len(rows) > limit
    rows = rows[:limit]
    return {
        "items": [view(r) for r in rows],
        "next_cursor": encode_cursor(rows[-1]["created_at"], rows[-1][id_column]) if more else None,
    }


# --- ingest ---------------------------------------------------------------------------------------


IdempotencyKey = Annotated[str, Header(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._:\-]+$")]


@router.post("/ingest", status_code=202, response_model=IngestResult, tags=["ingest"])
async def ingest(
    request: Request, response: Response, idempotency_key: IdempotencyKey, caller: Caller = Ingest
) -> Any:
    """Send a JSON array, `{"records": [...]}`, or JSONL (`application/x-ndjson`).

    Invalid records are quarantined; the rest are stored. Retrying with the same Idempotency-Key and
    body returns the first response without ingesting again.
    """
    return await receive(
        request, response, caller, idempotency_key, "telemetry.ingest", ingestion.parse, ingestion.store
    )


async def receive(
    request: Request, response: Response, caller: Caller, key: str, action: str, parse: Any, store: Any
) -> dict[str, Any]:
    if request.headers.get("content-encoding", "identity").lower() != "identity":
        raise HTTPException(415, "compressed bodies are not accepted")
    raw = await request.body()
    content_type = request.headers.get("content-type", "")
    result, replayed = await run_in_threadpool(_receive, caller, raw, content_type, key, action, parse, store)
    response.headers["Idempotency-Replayed"] = str(replayed).lower()
    return result


def _receive(
    caller: Caller, raw: bytes, content_type: str, key: str, action: str, parse: Any, store: Any
) -> tuple[dict[str, Any], bool]:
    settings, principal = caller.settings, caller.principal
    parsed = parse(raw, content_type, settings)
    ratelimit.consume(
        caller.db,
        principal.tenant_id,
        [("records", parsed.received, principal.records_per_minute or settings.tenant_records_per_minute)],
    )
    with caller.unit(action) as unit:
        request_hash = sha256(b"\0".join((action.encode(), content_type.encode(), raw)))
        stored = ingestion.claim_idempotency(unit.tx, key, request_hash, settings.idempotency_ttl_hours)
        if stored:
            unit.detail = {"idempotent_replay_of": stored["request_id"]}
            return stored, True
        counts = store(unit.tx, parsed, caller.request_id, settings)
        result = {"request_id": caller.request_id, **counts}
        unit.tx.run(
            "UPDATE idempotency_keys SET response = :r WHERE tenant_id = :tenant_id AND idem_key = :k",
            r=canonical(result),
            k=key,
        )
        unit.record_count = counts["received"]
        unit.detail = {k: counts[k] for k in ("accepted", "duplicates", "quarantined")}
    for outcome in ("accepted", "duplicates", "quarantined"):
        RECORDS.labels(outcome).inc(counts[outcome])
    return result, False


@router.get("/dead-letters", tags=["ingest"])
def dead_letters(caller: Caller = Read, limit: Limit = 50, cursor: Cursor = None) -> dict[str, Any]:
    """Quarantined records, redacted, with the reason each was rejected."""
    after = _after(cursor)
    with caller.unit("dead_letters.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM dead_letters WHERE tenant_id = :tenant_id AND (created_at < :c_ts OR"
            " (created_at = :c_ts AND dead_letter_id < :c_id)) ORDER BY created_at DESC, dead_letter_id DESC LIMIT :n",
            **after,
            n=limit + 1,
        )
        page = _page(
            rows,
            limit,
            lambda r: {
                "dead_letter_id": r["dead_letter_id"],
                "created_at": iso(r["created_at"]),
                "request_id": r["request_id"],
                "record_index": r["record_index"],
                "reason": r["reason"],
                "errors": json.loads(r["errors"]),
                "record_redacted": r["raw_redacted"],
                "sha256": r["raw_sha256"],
                "bytes": r["raw_bytes"],
            },
            "dead_letter_id",
        )
        unit.record_count = len(page["items"])
    return page


@router.get("/pipeline", tags=["ingest"])
def pipeline(caller: Caller = Read) -> dict[str, Any]:
    """Whether everything you sent has been evaluated."""
    with caller.unit("pipeline.read") as unit:
        states = {
            r["state"]: r["n"]
            for r in unit.tx.all(
                "SELECT state, COUNT(*) AS n FROM host_buckets WHERE tenant_id = :tenant_id GROUP BY state"
            )
        }
        oldest = unit.tx.one("SELECT MIN(due_at) AS due FROM host_queue WHERE tenant_id = :tenant_id")
        accounts = unit.tx.one(
            "SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN attempts >= :max THEN 1 ELSE 0 END), 0) AS failed"
            " FROM account_queue WHERE tenant_id = :tenant_id",
            max=caller.settings.worker_max_attempts,
        )
        assert accounts
        checked = unit.tx.one("SELECT COUNT(*) AS n FROM accounts WHERE tenant_id = :tenant_id")
        reviews = {
            r["status"]: r["n"]
            for r in unit.tx.all(
                "SELECT status, COUNT(*) AS n FROM account_cases WHERE tenant_id = :tenant_id"
                " AND severity_rank >= 2 GROUP BY status"
            )
        }
    return {
        "accounts_evaluated": checked["n"] if checked else 0,
        "reviews_medium_and_above": {
            "confirmed": reviews.get("confirmed", 0),
            "dismissed": reviews.get("dismissed", 0),
        },
        "accounts_pending": accounts["n"] - accounts["failed"],
        "accounts_failed": accounts["failed"],
        "windows_pending": states.get("pending", 0),
        "windows_evaluated": states.get("done", 0),
        "windows_failed": states.get("failed", 0),
        "next_evaluation_at": iso(oldest["due"]) if oldest else None,
        "rule_set_version": caller.settings.rule_set_version,
    }


# --- alerts ---------------------------------------------------------------------------------------


def _alert(row: Row) -> dict[str, Any]:
    return {
        "alert_id": row["alert_id"],
        "host_id": row["host_id"],
        "status": row["status"],
        "status_reason": row["status_reason"],
        "severity": row["severity"],
        "score": row["score"],
        "window_start": iso(row["window_start"]),
        "window_end": iso(row["window_end"]),
        "created_at": iso(row["created_at"]),
        "rule_set_version": row["rule_set_version"],
        "rule_set_digest": row["rule_set_digest"],
        "input_hash": row["input_hash"],
        "decision_hash": row["decision_hash"],
        "ingest_request_id": row["request_id"],
        "evidence": json.loads(row["detail"]),
    }


@router.get("/alerts", tags=["alerts"])
def alerts(
    caller: Caller = Read,
    limit: Limit = 50,
    cursor: Cursor = None,
    status: Annotated[str, Query(pattern="^(open|suppressed|superseded|all)$")] = "open",
    min_severity: Severity = "low",
    host_id: Annotated[str | None, Query(max_length=128, pattern=r"^[A-Za-z0-9._:\-]+$")] = None,
) -> dict[str, Any]:
    after = _after(cursor)
    with caller.unit("alerts.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM alerts WHERE tenant_id = :tenant_id AND severity_rank >= :rank"
            + (" AND status = :status" if status != "all" else "")
            + (" AND host_id = :host" if host_id else "")
            + " AND (created_at < :c_ts OR (created_at = :c_ts AND alert_id < :c_id))"
            " ORDER BY created_at DESC, alert_id DESC LIMIT :n",
            rank=SEVERITY_RANK[min_severity],
            n=limit + 1,
            **after,
            **({"status": status} if status != "all" else {}),
            **({"host": host_id.lower()} if host_id else {}),
        )
        page = _page(rows, limit, _alert, "alert_id")
        unit.record_count = len(page["items"])
    return page


@router.get("/alerts/{alert_id}", tags=["alerts"])
def alert(alert_id: Id, caller: Caller = Read) -> dict[str, Any]:
    with caller.unit("alerts.read") as unit:
        row = unit.tx.one(
            "SELECT * FROM alerts WHERE tenant_id = :tenant_id AND alert_id = :a", a=str(alert_id)
        )
        if not row:
            raise _missing()
        unit.record_count, unit.decision_hash = 1, row["decision_hash"]
    return _alert(row)


@router.post("/alerts/{alert_id}/replay", tags=["alerts"])
def replay_alert(alert_id: Id, caller: Caller = Read) -> dict[str, Any]:
    """Recompute the alert from its stored events and baseline, and compare the decision hashes."""
    with caller.unit("alerts.replay") as unit:
        row = unit.tx.one(
            "SELECT * FROM alerts WHERE tenant_id = :tenant_id AND alert_id = :a", a=str(alert_id)
        )
        if not row:
            raise _missing()
        try:
            result = correlate.replay(unit.tx, row)
        except correlate.InputsExpired:
            raise HTTPException(410, "the events behind this alert are no longer retained") from None
        unit.record_count, unit.decision_hash = 1, result["replayed_decision_hash"]
        unit.detail = {"match": result["match"]}
    return result


# --- baselines ------------------------------------------------------------------------------------


@router.get("/baselines", tags=["baselines"])
def baselines(
    caller: Caller = Read, limit: Limit = 50, after_host: Annotated[str, Query(max_length=128)] = ""
) -> dict[str, Any]:
    if "\x00" in after_host:
        raise HTTPException(422, "invalid after_host")
    with caller.unit("baselines.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM baselines WHERE tenant_id = :tenant_id AND host_id > :after"
            " ORDER BY host_id LIMIT :n",
            after=after_host,
            n=limit + 1,
        )
        items = [
            {
                "host_id": r["host_id"],
                "as_of": iso(r["as_of"]),
                "updated_at": iso(r["updated_at"]),
                "buckets_observed": json.loads(r["snapshot"])["buckets"],
            }
            for r in rows[:limit]
        ]
        unit.record_count = len(items)
    return {"items": items, "next_after_host": items[-1]["host_id"] if len(rows) > limit else None}


@router.get("/baselines/{host_id}", tags=["baselines"])
def baseline(host_id: Host, caller: Caller = Read) -> dict[str, Any]:
    with caller.unit("baselines.read") as unit:
        row = unit.tx.one(
            "SELECT * FROM baselines WHERE tenant_id = :tenant_id AND host_id = :h", h=host_id.lower()
        )
        if not row:
            raise _missing()
        unit.record_count = 1
    return {
        "host_id": row["host_id"],
        "as_of": iso(row["as_of"]),
        "updated_at": iso(row["updated_at"]),
        "baseline": json.loads(row["snapshot"]),
    }


@router.delete("/baselines/{host_id}", status_code=204, tags=["baselines"])
def reset_baseline(host_id: Host, caller: Caller = Admin) -> None:
    """Forget what is normal for a host, for example after it is rebuilt. Past alerts keep their own copy."""
    host = host_id.lower()
    with caller.unit("baselines.reset") as unit:
        if not unit.tx.run("DELETE FROM baselines WHERE tenant_id = :tenant_id AND host_id = :h", h=host):
            raise _missing()
        unit.tx.run(
            "UPDATE host_buckets SET summary = NULL WHERE tenant_id = :tenant_id AND host_id = :h", h=host
        )
        unit.record_count, unit.detail = 1, {"host_id": host}


# --- suppressions ---------------------------------------------------------------------------------


def _suppression(row: Row) -> dict[str, Any]:
    names = {rank: name for name, rank in SEVERITY_RANK.items()}
    return {
        "suppression_id": row["suppression_id"],
        "name": row["name"],
        "reason": row["reason"],
        "host_pattern": row["host_pattern"],
        "entity_pattern": row["entity_pattern"],
        "rule_codes": json.loads(row["rule_codes"]) if row["rule_codes"] else None,
        "max_severity": names[row["max_severity_rank"]],
        "created_at": iso(row["created_at"]),
        "created_by": row["created_by"],
        "expires_at": iso(row["expires_at"]),
        "revoked_at": iso(row["revoked_at"]),
        "active": row["revoked_at"] is None and row["expires_at"] > now_us(),
    }


@router.get("/suppressions", tags=["suppressions"])
def suppressions(caller: Caller = Read, limit: Limit = 50, cursor: Cursor = None) -> dict[str, Any]:
    after = _after(cursor)
    with caller.unit("suppressions.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM suppressions WHERE tenant_id = :tenant_id AND (created_at < :c_ts OR"
            " (created_at = :c_ts AND suppression_id < :c_id)) ORDER BY created_at DESC, suppression_id DESC LIMIT :n",
            **after,
            n=limit + 1,
        )
        page = _page(rows, limit, _suppression, "suppression_id")
        unit.record_count = len(page["items"])
    return page


@router.post("/suppressions", status_code=201, tags=["suppressions"])
def create_suppression(body: SuppressionCreate, caller: Caller = Admin) -> dict[str, Any]:
    """Every condition given must match. Matching alerts are stored as `suppressed`, not dropped.
    Critical alerts are only covered when `max_severity` says so."""
    ident, now = str(uuid.uuid4()), now_us()
    with caller.unit("suppressions.create") as unit:
        unit.tx.run(
            "INSERT INTO suppressions (tenant_id, suppression_id, name, reason, host_pattern, entity_pattern,"
            " rule_codes, max_severity_rank, created_at, created_by, expires_at) VALUES (:tenant_id, :id, :name,"
            " :reason, :host, :entity, :codes, :rank, :now, :by, :expires)",
            id=ident,
            name=body.name.replace("\x00", ""),
            reason=body.reason.replace("\x00", ""),
            host=body.host_pattern,
            entity=body.entity_pattern,
            codes=canonical(sorted(set(body.rule_codes))) if body.rule_codes else None,
            rank=SEVERITY_RANK[body.max_severity],
            now=now,
            by=caller.actor,
            expires=now + body.expires_in_days * DAY_US,
        )
        row = unit.tx.one(
            "SELECT * FROM suppressions WHERE tenant_id = :tenant_id AND suppression_id = :id", id=ident
        )
        assert row
        unit.record_count = 1
        unit.detail = {"suppression_id": ident, **body.model_dump(exclude={"name", "reason"})}
    return _suppression(row)


@router.delete("/suppressions/{suppression_id}", status_code=204, tags=["suppressions"])
def revoke_suppression(suppression_id: Id, caller: Caller = Admin) -> None:
    with caller.unit("suppressions.revoke") as unit:
        if not unit.tx.run(
            "UPDATE suppressions SET revoked_at = :now, revoked_by = :by WHERE tenant_id = :tenant_id"
            " AND suppression_id = :id AND revoked_at IS NULL",
            now=now_us(),
            by=caller.actor,
            id=str(suppression_id),
        ):
            raise _missing()
        unit.record_count, unit.detail = 1, {"suppression_id": str(suppression_id)}


def case_view(row: Row) -> dict[str, Any]:
    return {
        "case_id": row["case_id"],
        "account_id": row["account_id"],
        "status": row["status"],
        "severity": row["severity"],
        "score": row["score"],
        "created_at": iso(row["created_at"]),
        "rule_set_version": row["rule_set_version"],
        "input_hash": row["input_hash"],
        "decision_hash": row["decision_hash"],
        "evidence": json.loads(row["detail"]),
        "review": {"at": iso(row["reviewed_at"]), "by": row["reviewed_by"], "note": row["review_note"]}
        if row["reviewed_at"]
        else None,
    }


# --- audit and exports ----------------------------------------------------------------------------


@router.get("/audit", tags=["audit"])
def audit_log(
    caller: Caller = Admin,
    limit: Limit = 50,
    after_seq: Annotated[int, Query(ge=0, le=2**62)] = 0,
) -> dict[str, Any]:
    """Entries in chain order. Each `entry_hash` is SHA-256 over the canonical JSON of the other fields
    except `time`, so you can check the chain yourself."""
    with caller.unit("audit.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM audit_log WHERE tenant_id = :tenant_id AND seq > :s ORDER BY seq LIMIT :n",
            s=after_seq,
            n=limit + 1,
        )
        items = [audit.public(r) for r in rows[:limit]]
        unit.record_count = len(items)
    return {"items": items, "next_after_seq": items[-1]["seq"] if len(rows) > limit else None}


@router.get("/audit/verify", tags=["audit"])
def verify_audit(caller: Caller = Admin) -> dict[str, Any]:
    with caller.unit("audit.verify") as unit:
        result = audit.verify(unit.tx)
        unit.record_count, unit.detail = result["entries"], {"valid": result["valid"]}
    return result


@router.post("/exports", tags=["audit"])
def export(body: ExportRequest, request: Request, caller: Caller = Read) -> dict[str, Any]:
    """Alerts and account cases created in [start, end), every status included. Signed when a signing key is configured."""
    start, end = to_us(body.start), to_us(body.end)
    with caller.unit("alerts.export") as unit:
        rows = unit.tx.all(
            "SELECT * FROM alerts WHERE tenant_id = :tenant_id AND created_at >= :s AND created_at < :e"
            " ORDER BY created_at, alert_id LIMIT :n",
            s=start,
            e=end,
            n=MAX_EXPORT_ALERTS + 1,
        )
        if len(rows) > MAX_EXPORT_ALERTS:
            raise HTTPException(422, f"more than {MAX_EXPORT_ALERTS} alerts in range; ask for a shorter one")
        cases = unit.tx.all(
            "SELECT * FROM account_cases WHERE tenant_id = :tenant_id AND created_at >= :s AND created_at < :e"
            " ORDER BY created_at, case_id LIMIT :n",
            s=start,
            e=end,
            n=MAX_EXPORT_ALERTS + 1,
        )
        if len(cases) > MAX_EXPORT_ALERTS:
            raise HTTPException(422, f"more than {MAX_EXPORT_ALERTS} cases in range; ask for a shorter one")
        items, case_items = [_alert(r) for r in rows], [case_view(r) for r in cases]
        head = unit.tx.one("SELECT seq, entry_hash FROM audit_heads WHERE tenant_id = :tenant_id")
        bundle = {
            "format": "layerwatch.export.v1",
            "export_id": str(uuid.uuid4()),
            "tenant_id": caller.principal.tenant_id,
            "generated_at": iso(now_us()),
            "start": iso(start),
            "end": iso(end),
            "alert_count": len(items),
            "alerts_sha256": digest(items),
            "audit_head": dict(head) if head else None,
            "alerts": items,
            "account_case_count": len(case_items),
            "account_cases": case_items,
        }
        unit.record_count, unit.decision_hash = len(items) + len(case_items), digest(bundle)
        unit.detail = {"export_id": bundle["export_id"]}
    signer = request.app.state.signer
    return {"bundle": bundle, "signature": signer.sign(bundle) if signer else None}


@router.get("/signing-key", tags=["audit"])
def signing_key(request: Request, caller: Caller = Read) -> dict[str, Any]:
    signer = request.app.state.signer
    if not signer:
        raise HTTPException(404, "exports are not signed on this deployment")
    return {"algorithm": "ed25519", "key_id": signer.key_id, "public_key": signer.public_key}


@router.get("/me", tags=["keys"])
def me(caller: Caller = AnyKey) -> dict[str, Any]:
    """Who this key belongs to and what it may do."""
    with caller.unit("keys.whoami") as unit:
        tenant = unit.tx.one("SELECT name FROM tenants WHERE tenant_id = :tenant_id")
    return {
        "organisation": tenant["name"] if tenant else None,
        "key_id": caller.principal.key_id,
        "scopes": sorted(caller.principal.scopes),
    }


# --- keys -----------------------------------------------------------------------------------------


@router.get("/keys", tags=["keys"])
def keys(caller: Caller = Admin) -> dict[str, Any]:
    with caller.unit("keys.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM api_keys WHERE tenant_id = :tenant_id ORDER BY created_at DESC LIMIT 1000"
        )
        unit.record_count = len(rows)
    return {
        "items": [
            {
                "key_id": r["key_id"],
                "prefix": f"lwk_{r['prefix']}",
                "name": r["name"],
                "scopes": r["scopes"].split(),
                "created_at": iso(r["created_at"]),
                "created_by": r["created_by"],
                "expires_at": iso(r["expires_at"]),
                "revoked_at": iso(r["revoked_at"]),
                "last_used_at": iso(r["last_used_at"]),
                "rotated_from": r["rotated_from"],
            }
            for r in rows
        ]
    }


@router.post("/keys", status_code=201, tags=["keys"])
def create_key(body: KeyCreate, caller: Caller = Admin) -> dict[str, Any]:
    """The key is shown once, in this response."""
    with caller.unit("keys.create") as unit:
        key_id, key, expires_at = auth.create_key(
            unit.tx,
            caller.principal.tenant_id,
            body.name.replace("\x00", ""),
            list(body.scopes),
            body.expires_in_days,
            caller.actor,
            caller.settings.key_pepper,
        )
        unit.record_count, unit.detail = 1, {"key_id": key_id, "scopes": sorted(set(body.scopes))}
    return {"key_id": key_id, "key": key, "scopes": sorted(set(body.scopes)), "expires_at": iso(expires_at)}


@router.post("/keys/{key_id}/rotate", status_code=201, tags=["keys"])
def rotate_key(key_id: Id, body: KeyRotate, caller: Caller = Admin) -> dict[str, Any]:
    """Issue a replacement with the same scopes. The old key stops working after the grace period."""
    with caller.unit("keys.rotate") as unit:
        created = auth.rotate_key(
            unit.tx,
            str(key_id),
            body.grace_hours,
            body.expires_in_days,
            caller.actor,
            caller.settings.key_pepper,
        )
        if not created:
            raise _missing()
        unit.record_count, unit.detail = (
            1,
            {"old_key_id": str(key_id), "new_key_id": created[0], "grace_hours": body.grace_hours},
        )
    return {
        "key_id": created[0],
        "key": created[1],
        "expires_at": iso(created[2]),
        "rotated_from": str(key_id),
    }


@router.delete("/keys/{key_id}", status_code=204, tags=["keys"])
def revoke_key(key_id: Id, caller: Caller = Admin) -> None:
    """Takes effect on the next request."""
    with caller.unit("keys.revoke") as unit:
        if not auth.revoke_key(unit.tx, str(key_id)):
            raise _missing()
        unit.record_count, unit.detail = 1, {"key_id": str(key_id)}
