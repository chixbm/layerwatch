import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from importlib import resources
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy.exc import SQLAlchemyError

from .. import __version__
from ..config import Settings, get_settings
from ..db import Database
from ..detection import rulesets
from ..ingest import BadBatch, Conflict, QueueFull
from ..ratelimit import FailureGuard, RateLimited
from ..signing import Signer
from ..telemetry import RATE_LIMITED, configure_logging, request_id_var
from .account_routes import router as account_router
from .check_routes import router as check_router
from .middleware import BodyLimit, RequestContext
from .routes import router

logger = logging.getLogger("layerwatch.api")


def _error(status: int, message: str, headers: dict[str, str] | None = None, **extra: Any) -> JSONResponse:
    return JSONResponse({"detail": message, "request_id": request_id_var.get(), **extra}, status, headers)


# Own files only: no inline script, no third party, and no other site may frame the page.
UI_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:;"
    " base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _static(body: bytes, kind: str) -> Callable[[], Response]:
    def serve_file() -> Response:
        return Response(body, media_type=kind, headers={"Content-Security-Policy": UI_POLICY})

    return serve_file


def create_app(settings: Settings | None = None, db: Database | None = None) -> FastAPI:
    settings = settings or get_settings()
    database = db or Database(settings.database_url, settings.db_pool_size)
    rulesets.get(settings.rule_set_version)
    rulesets.get_account(settings.account_rule_set_version)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield  # uvicorn has already drained in-flight requests when this resumes
        database.dispose()

    docs = None if settings.env == "production" else "/docs"
    app = FastAPI(
        title="Layerwatch",
        version=__version__,
        lifespan=lifespan,
        docs_url=docs,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.settings, app.state.db = settings, database
    app.state.signer = Signer(settings.signing_key) if settings.signing_key else None
    app.state.failures = FailureGuard(settings.auth_failures_per_minute)
    app.add_middleware(BodyLimit, limit=settings.max_body_bytes)
    app.add_middleware(RequestContext)  # outermost
    app.include_router(router)
    app.include_router(account_router)
    app.state.scans = FailureGuard(settings.scans_per_minute)
    app.state.all_scans = FailureGuard(settings.all_scans_per_minute)
    if settings.public_check:
        app.include_router(check_router)

    ui = resources.files("layerwatch.ui")
    for path, name, kind in (
        ("/", "index.html", "text/html"),
        ("/check", "check.html", "text/html"),
        ("/ui/app.js", "app.js", "text/javascript"),
        ("/ui/check.js", "check.js", "text/javascript"),
        ("/ui/style.css", "style.css", "text/css"),
    ):
        if "check" in name and not settings.public_check:
            continue
        app.add_api_route(
            path, _static(ui.joinpath(name).read_bytes(), kind), methods=["GET"], include_in_schema=False
        )

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        try:
            problems = database.problems()
        except SQLAlchemyError:
            problems = ["database is unavailable"]
        return JSONResponse({"ready": not problems, "problems": problems}, 503 if problems else 200)

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.exception_handler(RateLimited)
    def rate_limited(_: Request, exc: RateLimited) -> JSONResponse:
        RATE_LIMITED.labels(exc.scope).inc()
        return _error(429, f"{exc.scope} rate limit exceeded", {"Retry-After": str(exc.retry_after)})

    @app.exception_handler(QueueFull)
    def queue_full(_: Request, exc: QueueFull) -> JSONResponse:
        RATE_LIMITED.labels("queue").inc()
        return _error(429, "too many windows are waiting for evaluation", {"Retry-After": "60"})

    @app.exception_handler(BadBatch)
    def bad_batch(_: Request, exc: BadBatch) -> JSONResponse:
        return _error(exc.status, exc.message)

    @app.exception_handler(Conflict)
    def conflict(_: Request, exc: Conflict) -> JSONResponse:
        return _error(409, str(exc))

    @app.exception_handler(RequestValidationError)
    def invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Leaves out the submitted values, which FastAPI's default response echoes.
        return _error(
            422,
            "request is not valid",
            errors=[{"field": ".".join(map(str, e["loc"])), "message": e["msg"]} for e in exc.errors()],
        )

    @app.exception_handler(SQLAlchemyError)
    def database_error(_: Request, exc: SQLAlchemyError) -> JSONResponse:
        # Type only: driver messages can contain row values.
        logger.error("database error: %s", type(exc).__name__)
        return _error(
            503,
            "storage is temporarily unavailable; retry with the same Idempotency-Key",
            {"Retry-After": "5"},
        )

    return app


def serve() -> FastAPI:
    """uvicorn --factory layerwatch.api.app:serve"""
    configure_logging()
    return create_app()
