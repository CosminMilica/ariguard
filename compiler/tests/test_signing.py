"""Policy-bundle signing (C2): the Python signer must produce exactly what the Go side verifies."""

from __future__ import annotations

import base64

import pytest

from ariguard_compiler import signing

# RFC 8032 section 7.1, TEST 1 (empty message). Go's crypto/ed25519 passes the same vectors, and
# ed25519 is deterministic, so matching it byte for byte means agents verify our signatures.
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
SIG = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


@pytest.fixture
def keyfiles(tmp_path):
    """The RFC key pair in the `ariguard-ctl keygen` file format (Go's 64-byte private key)."""
    key, pub = tmp_path / "policy.key", tmp_path / "policy.pub"
    key.write_text(base64.b64encode(SEED + PUB).decode() + "\n")
    pub.write_text(base64.b64encode(PUB).decode() + "\n")
    return key, pub


def test_signature_matches_rfc8032(keyfiles):
    key, pub = keyfiles
    sig = signing.sign(signing.load_private_key(key), b"")
    assert base64.b64decode(sig) == SIG
    assert signing.verify(signing.load_public_key(pub), b"", sig)


def test_verify_rejects_a_changed_bundle_or_signature(keyfiles):
    key, pub = keyfiles
    k, p = signing.load_private_key(key), signing.load_public_key(pub)
    sig = signing.sign(k, b"bundle")
    assert not signing.verify(p, b"bundle!", sig)
    assert not signing.verify(p, b"bundle", base64.b64encode(SIG).decode())
    assert not signing.verify(p, b"bundle", "not base64!")


@pytest.mark.parametrize(
    ("content", "want"),
    [
        (base64.b64encode(SEED).decode(), "is 32 bytes, want 64"),
        ("not base64!", "not base64"),
        (base64.b64encode(SEED + bytes(32)).decode(), "public half does not match"),
    ],
)
def test_load_private_key_rejects_bad_files(tmp_path, content, want):
    path = tmp_path / "bad.key"
    path.write_text(content)
    with pytest.raises(signing.SigningError, match=want):
        signing.load_private_key(path)


def test_load_public_key_rejects_a_private_key(keyfiles):
    key, _ = keyfiles
    with pytest.raises(signing.SigningError, match="is 64 bytes, want 32"):
        signing.load_public_key(key)
