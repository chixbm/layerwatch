"""Ed25519 signatures over the canonical JSON of an export bundle."""

import base64
import binascii
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .util import canonical, sha256


class Signer:
    def __init__(self, private_key_b64: str):
        try:
            self._key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64, validate=True))
        except (ValueError, binascii.Error):
            raise ValueError("LW_SIGNING_KEY must be a base64 32-byte Ed25519 private key") from None
        raw = self._key.public_key().public_bytes_raw()
        self.public_key = base64.b64encode(raw).decode()
        self.key_id = sha256(raw)[:16]

    def sign(self, bundle: dict[str, Any]) -> dict[str, Any]:
        signature = self._key.sign(canonical(bundle).encode())
        return {"algorithm": "ed25519", "key_id": self.key_id, "value": base64.b64encode(signature).decode()}


def generate() -> str:
    return base64.b64encode(Ed25519PrivateKey.generate().private_bytes_raw()).decode()


def verify_bundle(document: dict[str, Any], public_key_b64: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
        key.verify(base64.b64decode(document["signature"]["value"]), canonical(document["bundle"]).encode())
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False
