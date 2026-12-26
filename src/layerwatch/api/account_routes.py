"""Account integrity. The service recommends a review; people decide. It never blocks an account."""

import json
from functools import partial
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Path, Query, Request, Response

from .. import accounts, ingest
from ..db import Row
from ..schemas import SEVERITY_RANK, AccountIngestResult, CaseReview, Severity
from ..util import iso, now_us
from .deps import Admin, Caller, Ingest, Read
from .routes import Cursor, Id, IdempotencyKey, Limit, _after, _missing, _page, case_view, receive

router = APIRouter(prefix="/v1", tags=["accounts"])
AccountId = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:{}\-]{0,127}$")]


@router.post("/accounts/ingest", status_code=202, response_model=AccountIngestResult)
async def ingest_accounts(
    request: Request, response: Response, idempotency_key: IdempotencyKey, caller: Caller = Ingest
) -> Any:
    """Signup, login, identity and work events. IPs, devices, phones, emails, payout and document numbers are
    stored only as keyed hashes, and answers only as a similarity signature."""
    read = accounts.reader(caller.principal.tenant_id, caller.settings.key_pepper)
    parse = partial(ingest.parse, read=read, keep_content=False)
    return await receive(request, response, caller, idempotency_key, "accounts.ingest", parse, accounts.store)


@router.get("/account-cases")
def cases(
    caller: Caller = Read,
    limit: Limit = 50,
    cursor: Cursor = None,
    min_severity: Severity = "low",
    status: Annotated[str, Query(pattern="^(open|confirmed|dismissed|superseded|all)$")] = "open",
) -> dict[str, Any]:
    after = _after(cursor)
    with caller.unit("account_cases.list") as unit:
        rows = unit.tx.all(
            "SELECT * FROM account_cases WHERE tenant_id = :tenant_id AND severity_rank >= :rank"
            + (" AND status = :status" if status != "all" else "")
            + " AND (created_at < :c_ts OR (created_at = :c_ts AND case_id < :c_id))"
            " ORDER BY created_at DESC, case_id DESC LIMIT :n",
            rank=SEVERITY_RANK[min_severity],
            n=limit + 1,
            **after,
            **({"status": status} if status != "all" else {}),
        )
        page = _page(rows, limit, case_view, "case_id")
        unit.record_count = len(page["items"])
    return page


def _find(tx: Any, case_id: Any) -> Row:
    row = tx.one("SELECT * FROM account_cases WHERE tenant_id = :tenant_id AND case_id = :c", c=str(case_id))
    if not row:
        raise _missing()
    return row


@router.get("/account-cases/{case_id}")
def case(case_id: Id, caller: Caller = Read) -> dict[str, Any]:
    with caller.unit("account_cases.read") as unit:
        row = _find(unit.tx, case_id)
        unit.record_count, unit.decision_hash = 1, row["decision_hash"]
    return case_view(row)


@router.post("/account-cases/{case_id}/replay")
def replay_case(case_id: Id, caller: Caller = Read) -> dict[str, Any]:
    """Recompute the case from its stored snapshot, for example when a person appeals."""
    with caller.unit("account_cases.replay") as unit:
        result = accounts.replay(_find(unit.tx, case_id))
        unit.record_count, unit.decision_hash = 1, result["replayed_decision_hash"]
        unit.detail = {"match": result["match"]}
    return result


@router.post("/account-cases/{case_id}/review")
def review_case(case_id: Id, body: CaseReview, caller: Caller = Admin) -> dict[str, Any]:
    """Record a person's decision. A dismissed case is not raised again unless the facts change."""
    with caller.unit("account_cases.review") as unit:
        _find(unit.tx, case_id)
        if not unit.tx.run(
            "UPDATE account_cases SET status = :s, reviewed_at = :now, reviewed_by = :by, review_note = :note"
            " WHERE tenant_id = :tenant_id AND case_id = :c AND status = 'open'",
            s=body.decision,
            now=now_us(),
            by=caller.actor,
            note=body.note.replace("\x00", ""),
            c=str(case_id),
        ):
            raise HTTPException(409, "this case is no longer open")
        row = _find(unit.tx, case_id)
        unit.record_count, unit.decision_hash = 1, row["decision_hash"]
        unit.detail = {"case_id": str(case_id), "decision": body.decision}
    return case_view(row)


@router.get("/accounts/{account_id}")
def account(account_id: AccountId, caller: Caller = Read) -> dict[str, Any]:
    with caller.unit("accounts.read") as unit:
        row = unit.tx.one(
            "SELECT * FROM accounts WHERE tenant_id = :tenant_id AND account_id = :a", a=account_id
        )
        if not row:
            raise _missing()
        unit.record_count, unit.decision_hash = 1, row["decision_hash"]
    return {
        "account_id": account_id,
        "score": row["score"],
        "evaluated_at": iso(row["evaluated_at"]),
        "linked_accounts": json.loads(row["linked"]),
        "decision_hash": row["decision_hash"],
    }


@router.delete("/accounts/{account_id}", status_code=204)
def erase_account(account_id: AccountId, caller: Caller = Admin) -> None:
    """Erase what is stored about one account. The audit log keeps the opaque account id."""
    with caller.unit("accounts.erase") as unit:
        unit.record_count = accounts.erase(unit.tx, account_id)
        if not unit.record_count:
            raise _missing()
        unit.detail = {"account_id": account_id}
