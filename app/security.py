"""Cryptographic primitives: HKDF key separation, AES-256-GCM with AAD, PBKDF2, and HMAC sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_master_key

SESSION_TTL_SECONDS = 7 * 24 * 3600


def _derive_subkey(info: bytes) -> bytes:
    """Derive an independent 256-bit subkey via HKDF-SHA256 from the master key."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"campusmeal-autobooker-v2",
        info=info,
    )
    return hkdf.derive(get_master_key())


def derive_rate_limit_key(value: str) -> str:
    """Return a keyed digest so rate-limit storage does not retain raw IPs or identifiers."""
    return hmac.new(
        _derive_subkey(b"rate-limit-key-v1"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def encrypt_secret(plaintext: str, *, context_aad: str = "global") -> str:
    """Encrypt a secret string using AES-256-GCM with domain-separated key and AAD."""
    key = _derive_subkey(b"credential-aesgcm-v1")
    nonce = secrets.token_bytes(12)
    aad = context_aad.encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return "v2:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_secret(token: str, *, context_aad: str = "global") -> str:
    """Decrypt a secret produced by encrypt_secret (supports v2 HKDF+AAD and legacy v1)."""
    if token.startswith("v2:"):
        key = _derive_subkey(b"credential-aesgcm-v1")
        raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        return AESGCM(key).decrypt(nonce, ct, context_aad.encode("utf-8")).decode("utf-8")

    # Legacy v1 fallback
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(get_master_key()).decrypt(nonce, ct, None).decode("utf-8")


PBKDF2_ITERATIONS = 600_000


def hash_passphrase(passphrase: str) -> str:
    """Hash a dashboard passphrase using OWASP-recommended PBKDF2-HMAC-SHA256 (600k iterations)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def needs_passphrase_rehash(stored_hash: str) -> bool:
    """Return True if stored_hash uses a legacy iteration count or format."""
    if not stored_hash.startswith("pbkdf2_sha256$"):
        return True
    try:
        _, iters_str, _, _ = stored_hash.split("$", 3)
        return int(iters_str) < PBKDF2_ITERATIONS
    except ValueError:
        return True


def verify_passphrase(passphrase: str, stored_hash: str) -> bool:
    """Verify a dashboard passphrase against versioned or legacy PBKDF2 hashes in constant time."""
    try:
        if stored_hash.startswith("pbkdf2_sha256$"):
            _, iters_str, salt_hex, digest_hex = stored_hash.split("$", 3)
            iterations = int(iters_str)
            if iterations < 100_000 or iterations > 5_000_000:
                return False
        else:
            salt_hex, digest_hex = stored_hash.split(":", 1)
            iterations = 200_000
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def create_session_token(
    student_id: int, identifier: str, *, session_version: int = 1
) -> str:
    """Create an HMAC-SHA256 signed session token using a dedicated signing subkey."""
    payload = {
        "sid": student_id,
        "sub": identifier,
        "ver": int(session_version),
        "iat": int(time.time()),
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    signing_key = _derive_subkey(b"session-cookie-hmac-v1")
    sig = hmac.new(signing_key, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}"


def verify_session_token(token: str) -> dict[str, Any] | None:
    """Validate signature and expiry of a session token."""
    if not token or "." not in token:
        return None
    encoded, sig = token.rsplit(".", 1)
    signing_key = _derive_subkey(b"session-cookie-hmac-v1")
    expected = hmac.new(signing_key, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    try:
        sid = int(payload["sid"])
        ver = int(payload.get("ver", 1))
        iat = int(payload["iat"])
        exp = int(payload["exp"])
        sub = str(payload["sub"])
    except (KeyError, TypeError, ValueError):
        return None
    if sid <= 0 or ver < 1 or not sub or iat > exp or exp < int(time.time()):
        return None
    return {"sid": sid, "sub": sub, "ver": ver, "iat": iat, "exp": exp}
