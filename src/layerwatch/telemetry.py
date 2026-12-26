"""Structured JSON logs with correlation IDs, and Prometheus metrics (no tenant labels)."""

import json
import logging
import sys
from contextvars import ContextVar
from logging.handlers import RotatingFileHandler
from pathlib import Path

from prometheus_client import Counter, Gauge, Histogram

from .redaction import redact_text
from .util import iso, now_us

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

HTTP_REQUESTS = Counter("layerwatch_http_requests_total", "HTTP requests", ["method", "route", "status"])
HTTP_SECONDS = Histogram("layerwatch_http_request_seconds", "HTTP latency", ["route"])
AUTH_FAILURES = Counter("layerwatch_auth_failures_total", "Rejected credentials")
RATE_LIMITED = Counter("layerwatch_rate_limited_total", "Requests rejected by a limit", ["scope"])
RECORDS = Counter("layerwatch_records_total", "Ingested records", ["outcome"])
WINDOWS = Counter("layerwatch_windows_evaluated_total", "Window evaluations", ["outcome"])
WINDOW_SECONDS = Histogram("layerwatch_window_evaluation_seconds", "Window evaluation time")
ALERTS = Counter("layerwatch_alerts_total", "Alerts written", ["severity", "status"])
ACCOUNTS = Counter("layerwatch_accounts_evaluated_total", "Account evaluations", ["outcome"])
QUEUE_HOSTS = Gauge("layerwatch_queue_hosts", "Hosts with due or future work")
QUEUE_LAG = Gauge("layerwatch_queue_lag_seconds", "Age of the oldest overdue host")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": iso(now_us()),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": redact_text(record.getMessage()[:8192]),
            "request_id": request_id_var.get(),
            **getattr(record, "fields", {}),
        }
        if record.exc_info:
            entry["exception"] = redact_text(self.formatException(record.exc_info)[:16384])
        return json.dumps(entry, default=str)


def configure_logging(file: Path | None = None) -> None:
    handler: logging.Handler = (
        RotatingFileHandler(file, maxBytes=10_000_000, backupCount=3, encoding="utf-8")
        if file
        else logging.StreamHandler(sys.stdout)
    )
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    logging.getLogger("uvicorn.access").disabled = True  # replaced by our own request log


def log(logger: logging.Logger, message: str, level: int = logging.INFO, **fields: object) -> None:
    logger.log(level, message, extra={"fields": fields})
