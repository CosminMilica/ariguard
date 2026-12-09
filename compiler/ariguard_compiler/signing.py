"""Policy-bundle signing (C2), compatible with ``pkg/fsm/sign.go`` and ``ariguard-ctl``.

Key files are the ones ``ariguard-ctl keygen`` writes: one base64 line each, the private key in Go's
64-byte ed25519 form (seed followed by the public key), the public key as 32 bytes. The signature is
detached and travels base64-encoded in the ``X-Policy-Signature`` header, like ``ariguard-ctl
policy push``.
"""

from __future__ import annotations

import base64
import binascii
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HEADER = "X-Policy-Signature"


class SigningError(ValueError):
    """A key file that cannot be used for signing or verification."""


def _decode(path: str | Path, size: int, what: str) -> bytes:
    try:
        raw = base64.b64decode(Path(path).read_text().strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SigningError(f"{path}: {what} is not base64: {exc}") from exc
    if len(raw) != size:
        raise SigningError(f"{path}: {what} is {len(raw)} bytes, want {size}")
    return raw


def _raw_public(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    raw = _decode(path, 64, "private key")
    key = Ed25519PrivateKey.from_private_bytes(raw[:32])
    if _raw_public(key.public_key()) != raw[32:]:
        raise SigningError(f"{path}: private key is corrupt (its public half does not match)")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(_decode(path, 32, "public key"))


def sign(key: Ed25519PrivateKey, bundle: bytes) -> str:
    """The base64 detached signature of ``bundle``, as sent in ``X-Policy-Signature``."""
    return base64.b64encode(key.sign(bundle)).decode("ascii")


def verify(pub: Ed25519PublicKey, bundle: bytes, signature: str) -> bool:
    try:
        pub.verify(base64.b64decode(signature, validate=True), bundle)
    except (InvalidSignature, binascii.Error, ValueError):
        return False
    return True
