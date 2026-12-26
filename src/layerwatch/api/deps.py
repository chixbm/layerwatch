"""Request-scoped access. Handlers reach the database only through `Caller.unit`, which fixes the
tenant from the authenticated key and writes the audit entry in the same transaction."""

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .. import audit, auth, ratelimit
from ..config import Settings
from ..db import Database, Tx
from ..telemetry import AUTH_FAILURES, log, request_id_var

logger = logging.getLogger("layerwatch.auth")
_bearer = HTTPBearer(auto_error=False, description="API key: lwk_...")


class Unit:
    """Handlers fill in the counts that end up in the audit entry."""

    def __init__(self, tx: Tx):
        self.tx = tx
        self.record_count = 0
        self.decision_hash: str | None = None
        self.detail: dict[str, Any] = {}


class Caller:
    def __init__(self, request: Request, principal: auth.Principal):
        self.db: Database = request.app.state.db
        self.settings: Settings = request.app.state.settings
        self.principal = principal
        self.actor = f"key:{principal.key_id}"
        self.ip = request.client.host if request.client else "-"
        self.endpoint = f"{request.method} {getattr(request.scope.get('route'), 'path', '-')}"
        self.request_id = request_id_var.get()

    def audit(self, tx: Tx, action: str, **fields: Any) -> None:
        audit.append(
            tx,
            actor=self.actor,
            action=action,
            endpoint=self.endpoint,
            ip=self.ip,
            request_id=self.request_id,
            **fields,
        )

    @contextmanager
    def unit(self, action: str) -> Iterator[Unit]:
        with self.db.tenant_tx(self.principal.tenant_id) as tx:
            unit = Unit(tx)
            yield unit
            self.audit(
                tx,
                action,
                record_count=unit.record_count,
                decision_hash=unit.decision_hash,
                detail=unit.detail,
            )


def require(scope: str | None) -> Callable[..., Caller]:
    def dependency(
        request: Request, credentials: HTTPAuthorizationCredentials | None = Security(_bearer)
    ) -> Caller:
        state = request.app.state
        settings: Settings = state.settings
        ip = request.client.host if request.client else "-"
        if state.failures.blocked(ip):
            raise ratelimit.RateLimited("auth", 60)
        header = f"{credentials.scheme} {credentials.credentials}" if credentials else None
        principal = auth.authenticate(state.db, header, settings.key_pepper)
        if principal is None:
            state.failures.record(ip)
            AUTH_FAILURES.inc()
            log(logger, "authentication failed", logging.WARNING, ip=ip)
            raise HTTPException(
                401, "invalid, expired or revoked API key", headers={"WWW-Authenticate": "Bearer"}
            )
        request.state.who = {"tenant_id": principal.tenant_id, "key_id": principal.key_id}
        ratelimit.consume(
            state.db,
            principal.tenant_id,
            [
                (f"key:{principal.key_id}", 1, settings.key_requests_per_minute),
                ("tenant", 1, principal.requests_per_minute or settings.tenant_requests_per_minute),
            ],
        )
        caller = Caller(request, principal)
        if scope and scope not in principal.scopes:
            with state.db.tenant_tx(principal.tenant_id) as tx:
                caller.audit(tx, "access.denied", outcome="denied", detail={"required_scope": scope})
            raise HTTPException(403, f"this key does not have the {scope!r} scope")
        return caller

    return dependency


Ingest = Depends(require("ingest"))
Read = Depends(require("read"))
Admin = Depends(require("admin"))
AnyKey = Depends(require(None))
