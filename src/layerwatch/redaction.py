"""Removes secrets before anything is stored, hashed for storage, or logged."""

import re
from typing import Any

MAX_STRING = 8192
MAX_DEPTH = 4

_SENSITIVE_PARTS = (
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "privatekey",
    "accesskey",
    "sessionid",
    "sessionkey",
    "bearer",
    "jwt",
)
_SENSITIVE_EXACT = {"auth", "pass", "creds", "sid", "xauth"}

_NAME = (
    r"(?:[\w-]{0,40}(?:password|passwd|passphrase|pwd|secret|token|api[-_]?key|access[-_]?key|credentials?"
    r"|session[-_]?id)|auth|pass)"
)
_VALUE = r"""(?:"[^"]*"|'[^']*'|[^\s"'&;,]+)"""

# Order matters: whole headers and key blocks go before the narrower patterns.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----.*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|\Z)", re.S
        ),
        "[REDACTED:private_key]",
    ),
    (
        re.compile(
            r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-api-key|x-auth-token)\s*[:=]\s*[^\r\n\"']+"
        ),
        r"\1: [REDACTED:header]",
    ),
    (
        re.compile(
            r"(?i)(\s[-/](?:e|en|enc|enco|encod|encode|encoded|encodedc\w{0,8}|ec)\s+)[\"']?[A-Za-z0-9+/=]{16,}[\"']?"
        ),
        r"\1[REDACTED:encoded_command]",
    ),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED:credential]"),
    (re.compile(r"(?<![\w-])eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"), "[REDACTED:jwt]"),
    (re.compile(r"(://)[^/\s:@]{0,256}:[^@/\s]{1,256}@"), r"\1[REDACTED:userinfo]@"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED:aws_key]"),
    (
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|xox[abprs]-[\w-]{10,}|sk-[\w-]{20,}"
            r"|AIza[\w-]{30,}|lwk_[\w-]{20,})"
        ),
        "[REDACTED:api_token]",
    ),
    (
        re.compile(rf"(?i)((?<![\w-])(?:--?|/)?{_NAME}(?:[\"\']?\s*[=:]\s*))(?!\[REDACTED){_VALUE}"),
        r"\1[REDACTED:value]",
    ),
    (re.compile(rf"(?i)((?<!\S)(?:--?|/){_NAME}\s+)(?!\[REDACTED){_VALUE}"), r"\1[REDACTED:value]"),
    (
        re.compile(r"((?<!\S)(?:-u|--user|--proxy-user)[\s=]+[\"']?[^\s:\"']{1,128}:)[^\s\"']+"),
        r"\1[REDACTED:value]",
    ),
]


def is_sensitive_name(name: str) -> bool:
    flat = re.sub(r"[^a-z0-9]", "", name.lower())
    return flat in _SENSITIVE_EXACT or any(part in flat for part in _SENSITIVE_PARTS)


def redact_text(value: str) -> str:
    for pattern, replacement in _PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: "[REDACTED:field]" if is_sensitive_name(k) and v is not None else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return redact_text(value) if isinstance(value, str) else value


def oversized(value: Any, depth: int = 0) -> str | None:
    """Checked before redaction so the patterns only ever see bounded input."""
    if isinstance(value, str):
        return f"string longer than {MAX_STRING} characters" if len(value) > MAX_STRING else None
    if isinstance(value, dict | list):
        if depth >= MAX_DEPTH:
            return f"nesting deeper than {MAX_DEPTH}"
        if len(value) > 256:
            return "more than 256 members in one container"
        items = [*value.keys(), *value.values()] if isinstance(value, dict) else value
        return next((problem for v in items if (problem := oversized(v, depth + 1))), None)
    return None
