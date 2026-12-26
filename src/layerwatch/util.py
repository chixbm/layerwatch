import base64
import hashlib
import json
import time
from datetime import UTC, datetime
from typing import Any

US = 1_000_000
MINUTE_US = 60 * US
HOUR_US = 60 * MINUTE_US
DAY_US = 24 * HOUR_US


def now_us() -> int:
    return time.time_ns() // 1000


def iso(us: int | None) -> str | None:
    if us is None:
        return None
    seconds, micros = divmod(us, US)
    return datetime.fromtimestamp(seconds, UTC).replace(microsecond=micros).isoformat().replace("+00:00", "Z")


def to_us(value: datetime) -> int:
    delta = value.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86400 + delta.seconds) * US + delta.microseconds


def canonical(value: Any) -> str:
    """The one JSON form used for storage, hashing and signing.

    ASCII output also keeps NULs and lone surrogates as escapes, which PostgreSQL TEXT requires.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sha256(data: str | bytes) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def digest(value: Any) -> str:
    return sha256(canonical(value))


def encode_cursor(ts: int, ident: str) -> str:
    return base64.urlsafe_b64encode(canonical([ts, ident]).encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[int, str]:
    try:
        ts, ident = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
        if type(ts) is int and abs(ts) < 2**62 and isinstance(ident, str) and "\x00" not in ident:
            return ts, ident
    except (ValueError, TypeError):
        pass
    raise ValueError("invalid cursor")
