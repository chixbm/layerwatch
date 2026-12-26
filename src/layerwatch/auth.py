"""API keys: `lwk_<12-char prefix>_<43-char secret>`.

The secret is 256 random bits, so a salted, peppered SHA-256 is as strong as Argon2id here and does
not let unauthenticated callers burn CPU and memory on every request. The hash algorithm is stored
per key so it can change later.
"""

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass

from .db import Database, Row, Tx
from .util import DAY_US, HOUR_US, MINUTE_US, now_us

HASH_ALG = "hmac-sha256-v1"
_KEY = re.compile(r"lwk_([a-z0-9]{12})_([A-Za-z0-9_-]{43})")
_DUMMY_SALT = "00" * 16


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    key_id: str
    scopes: frozenset[str]
    requests_per_minute: int | None
    records_per_minute: int | None


def _hash(secret: str, salt: str, pepper: str) -> str:
    return hmac.new(pepper.encode(), bytes.fromhex(salt) + secret.encode(), hashlib.sha256).hexdigest()


def create_key(
    tx: Tx,
    tenant_id: str,
    name: str,
    scopes: list[str],
    expires_in_days: int,
    created_by: str,
    pepper: str,
    rotated_from: str | None = None,
) -> tuple[str, str, int]:
    """Returns (key_id, plaintext, expires_at). The plaintext is never stored."""
    prefix = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(12))
    secret, salt, key_id, now = secrets.token_urlsafe(32), secrets.token_hex(16), str(uuid.uuid4()), now_us()
    expires_at = now + expires_in_days * DAY_US
    tx.run(
        "INSERT INTO api_keys (key_id, tenant_id, prefix, salt, key_hash, hash_alg, name, scopes, created_at,"
        " created_by, expires_at, rotated_from) VALUES (:key_id, :tenant_id, :prefix, :salt, :key_hash, :alg,"
        " :name, :scopes, :now, :created_by, :expires_at, :rotated_from)",
        key_id=key_id,
        tenant_id=tenant_id,
        prefix=prefix,
        salt=salt,
        key_hash=_hash(secret, salt, pepper),
        alg=HASH_ALG,
        name=name,
        scopes=" ".join(sorted(set(scopes))),
        now=now,
        created_by=created_by,
        expires_at=expires_at,
        rotated_from=rotated_from,
    )
    return key_id, f"lwk_{prefix}_{secret}", expires_at


def authenticate(db: Database, header: str | None, pepper: str) -> Principal | None:
    scheme, _, token = (header or "").partition(" ")
    match = _KEY.fullmatch(token.strip())
    if scheme.lower() != "bearer" or not match:
        return None
    prefix, secret = match.groups()
    now = now_us()
    with db.system_tx() as tx:
        row = tx.one(
            "SELECT k.*, t.requests_per_minute, t.records_per_minute, t.status FROM api_keys k"
            " JOIN tenants t ON t.tenant_id = k.tenant_id WHERE k.prefix = :prefix",
            prefix=prefix,
        )
        # Hash even for an unknown prefix so timing does not reveal which prefixes exist.
        computed = _hash(secret, row["salt"] if row else _DUMMY_SALT, pepper)
        valid = hmac.compare_digest(computed, row["key_hash"] if row else "0" * 64)
        if not row or not valid or not _is_live(row, now):
            return None
        if (row["last_used_at"] or 0) < now - MINUTE_US:
            tx.run(
                "UPDATE api_keys SET last_used_at = :now WHERE key_id = :key_id",
                now=now,
                key_id=row["key_id"],
            )
    return Principal(
        row["tenant_id"],
        row["key_id"],
        frozenset(row["scopes"].split()),
        row["requests_per_minute"],
        row["records_per_minute"],
    )


def _is_live(row: Row, now: int) -> bool:
    return (
        row["status"] == "active"
        and row["hash_alg"] == HASH_ALG
        and row["revoked_at"] is None
        and (row["expires_at"] is None or row["expires_at"] > now)
    )


def rotate_key(
    tx: Tx, key_id: str, grace_hours: int, expires_in_days: int, actor: str, pepper: str
) -> tuple[str, str, int] | None:
    now = now_us()
    old = tx.one(
        "SELECT * FROM api_keys WHERE tenant_id = :tenant_id AND key_id = :key_id AND revoked_at IS NULL"
        " AND (expires_at IS NULL OR expires_at > :now)",
        key_id=key_id,
        now=now,
    )
    if not old:
        return None
    assert tx.tenant_id
    created = create_key(
        tx,
        tx.tenant_id,
        old["name"],
        old["scopes"].split(),
        expires_in_days,
        actor,
        pepper,
        rotated_from=key_id,
    )
    cutoff = now + grace_hours * HOUR_US
    tx.run(
        "UPDATE api_keys SET expires_at = :cutoff WHERE tenant_id = :tenant_id AND key_id = :key_id"
        " AND (expires_at IS NULL OR expires_at > :cutoff)",
        cutoff=cutoff,
        key_id=key_id,
    )
    return created


def revoke_key(tx: Tx, key_id: str) -> bool:
    return (
        tx.run(
            "UPDATE api_keys SET revoked_at = :now WHERE tenant_id = :tenant_id AND key_id = :key_id"
            " AND revoked_at IS NULL",
            now=now_us(),
            key_id=key_id,
        )
        == 1
    )
