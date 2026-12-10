"""Cryptographic primitives: split RSA-OAEP+AES-GCM envelopes, HKDF subkeys, SERVER_PEPPER, PBKDF2, and log scrubbing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import time
from functools import lru_cache
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_master_key

SESSION_TTL_SECONDS = 7 * 24 * 3600
MIN_SPLIT_RSA_BITS = 3072
CANARY_JOB_KEY = "job:canary_00000000"
CANARY_DECOY_TOKEN_MARKER = "sb_canary_decoy_token_do_not_use"  # nosec B105 - canary trap marker, not a real credential


class SplitKeyDecryptionError(PermissionError):
    """Raised when a split-key v3 ciphertext cannot be unwrapped by this process."""


def _zero_bytearray(buf: bytearray) -> None:
    for idx in range(len(buf)):
        buf[idx] = 0


def _decode_pem_env(raw_val: str) -> bytes:
    cleaned = raw_val.strip()
    if cleaned.startswith("base64:"):
        return base64.b64decode(cleaned[7:].strip().encode("ascii"))
    return cleaned.replace("\\n", "\n").encode("utf-8")


@lru_cache(maxsize=4)
def _load_worker_public_key(raw_pem: str) -> rsa.RSAPublicKey | None:
    if not raw_pem:
        return None
    pub = serialization.load_pem_public_key(_decode_pem_env(raw_pem))
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < MIN_SPLIT_RSA_BITS:
        raise ValueError(
            f"WORKER_PUBLIC_KEY_PEM must be an RSA key of at least {MIN_SPLIT_RSA_BITS} bits."
        )
    return pub


@lru_cache(maxsize=4)
def _load_worker_private_key(
    raw_pem: str, passphrase: str | None = None
) -> rsa.RSAPrivateKey | None:
    if not raw_pem:
        return None
    pw_bytes = passphrase.encode("utf-8") if passphrase else None
    priv = serialization.load_pem_private_key(_decode_pem_env(raw_pem), password=pw_bytes)
    if not isinstance(priv, rsa.RSAPrivateKey) or priv.key_size < MIN_SPLIT_RSA_BITS:
        raise ValueError(
            f"WORKER_PRIVATE_KEY_PEM must be an RSA key of at least {MIN_SPLIT_RSA_BITS} bits."
        )
    return priv


def is_split_key_enabled() -> bool:
    """Return True when split asymmetric encryption (WORKER_PUBLIC_KEY_PEM) is configured."""
    return bool(os.environ.get("WORKER_PUBLIC_KEY_PEM", "").strip())


def is_worker_decrypt_capable() -> bool:
    """Return True if this process can unwrap v3 split-key tokens (or split mode is off)."""
    if not is_split_key_enabled():
        return True
    return bool(os.environ.get("WORKER_PRIVATE_KEY_PEM", "").strip())


def has_split_worker_public_only() -> bool:
    """Return True for a hardened public API container holding only the worker public key."""
    return is_split_key_enabled() and not bool(
        os.environ.get("WORKER_PRIVATE_KEY_PEM", "").strip()
    )


def generate_worker_keypair(key_size: int = 4096) -> tuple[str, str]:
    """Generate a split (private_pem, public_pem) RSA-OAEP worker keypair."""
    if key_size < MIN_SPLIT_RSA_BITS:
        raise ValueError(f"RSA key_size must be at least {MIN_SPLIT_RSA_BITS} bits.")
    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def _derive_subkey(info: bytes) -> bytes:
    """Derive an independent 256-bit subkey via HKDF-SHA256 from the master key."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"campusmeal-autobooker-v2",
        info=info,
    )
    return hkdf.derive(get_master_key())


def _get_server_pepper_key() -> bytes:
    """Return the dedicated 256-bit HMAC pepper or HKDF-derived fallback."""
    env_pepper = os.environ.get("SERVER_PEPPER", "").strip()
    if env_pepper:
        if len(env_pepper) < 32:
            raise ValueError("SERVER_PEPPER must be at least 32 characters (256-bit hex preferred).")
        if len(env_pepper) == 64:
            try:
                return bytes.fromhex(env_pepper)
            except ValueError:
                pass
        return hashlib.sha256(env_pepper.encode("utf-8")).digest()
    return _derive_subkey(b"server-pepper-anon-id-v1")


def compute_anon_id(identifier: str) -> str:
    """Compute an irreversible HMAC-SHA256 anon_id using SERVER_PEPPER (resistant to 10-digit brute-force)."""
    cleaned = identifier.strip().lower()
    digest = hmac.new(
        _get_server_pepper_key(),
        cleaned.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"anon_{digest}"


def is_zero_pii_mode() -> bool:
    """Return True when ZERO_PII_MODE is enabled to keep DB/API free of raw PII."""
    return os.environ.get("ZERO_PII_MODE", "").strip().lower() in ("1", "true", "yes")


def blind_spacebasic_account(user_id: str, tenant_id: str) -> tuple[str, str]:
    """Return blinded SpaceBasic account IDs in ZERO_PII_MODE, or raw IDs otherwise."""
    uid = str(user_id or "").strip()
    tid = str(tenant_id or "").strip()
    if not uid or not tid:
        return uid, tid
    if not is_zero_pii_mode():
        return uid, tid
    return compute_anon_id(f"sb_uid:{uid}"), compute_anon_id(f"sb_tid:{tid}")


def blind_signature_proof(anon_id: str, signature_name: str) -> str:
    """Return an irreversible HMAC proof of the typed enrollment signature for ZERO_PII_MODE."""
    cleaned_sig = " ".join(signature_name.split()).casefold()
    if not cleaned_sig:
        return ""
    return f"sig:{compute_anon_id(f'sig:{anon_id}:{cleaned_sig}')}"


def derive_rate_limit_key(value: str) -> str:
    """Return a keyed digest so rate-limit storage does not retain raw IPs or identifiers."""
    env_pepper = os.environ.get("SERVER_PEPPER", "").strip()
    key = (
        hmac.new(_get_server_pepper_key(), b"rate-limit-v2", hashlib.sha256).digest()
        if env_pepper
        else _derive_subkey(b"rate-limit-key-v1")
    )
    return hmac.new(
        key,
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def encrypt_secret(plaintext: str, *, context_aad: str = "global") -> str:
    """Encrypt a secret using split v3 RSA-OAEP+AES-256-GCM+AAD when configured, else v2 AES-256-GCM."""
    pt_buf = bytearray(plaintext.encode("utf-8"))
    try:
        pub_pem = os.environ.get("WORKER_PUBLIC_KEY_PEM", "").strip()
        if pub_pem:
            pub = _load_worker_public_key(pub_pem)
            if pub is None:
                raise ValueError("WORKER_PUBLIC_KEY_PEM could not be loaded.")
            dek_buf = bytearray(AESGCM.generate_key(bit_length=256))
            try:
                nonce = secrets.token_bytes(12)
                aad_bytes = context_aad.encode("utf-8")
                ct = AESGCM(bytes(dek_buf)).encrypt(
                    nonce, bytes(pt_buf), b"v3|" + aad_bytes
                )
                wrapped_dek = pub.encrypt(
                    bytes(dek_buf),
                    asym_padding.OAEP(
                        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=aad_bytes,
                    ),
                )
                envelope = struct.pack("!H", len(wrapped_dek)) + wrapped_dek + nonce + ct
                return "v3:" + base64.urlsafe_b64encode(envelope).decode("ascii")
            finally:
                _zero_bytearray(dek_buf)

        key = _derive_subkey(b"credential-aesgcm-v1")
        nonce = secrets.token_bytes(12)
        aad = context_aad.encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, bytes(pt_buf), aad)
        return "v2:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    finally:
        _zero_bytearray(pt_buf)


def seal_for_worker_only(sensitive_obj: dict[str, Any], anon_id: str) -> str:
    """Seal a JSON dictionary into a split-key v3 envelope decryptable strictly by the isolated worker."""
    if not is_split_key_enabled():
        raise ValueError("WORKER_PUBLIC_KEY_PEM must be set for split-key sealing.")
    raw = json.dumps(sensitive_obj, separators=(",", ":"))
    return encrypt_secret(raw, context_aad=f"worker:{anon_id}")


def open_in_worker_only(sealed_token: str, anon_id: str) -> dict[str, Any]:
    """Open a worker-only v3 envelope (fails unless WORKER_PRIVATE_KEY_PEM matches and AAD matches anon_id)."""
    if not sealed_token.startswith("v3:"):
        raise ValueError("Expected v3 split-key envelope.")
    raw = decrypt_secret(sealed_token, context_aad=f"worker:{anon_id}")
    return json.loads(raw)


def emit_canary_alert(event: str, detail: str = "") -> None:
    """Emit a scrubbed critical security alert when a canary or decoy trap triggers."""
    safe_event = scrub_sensitive_text(event)[:80]
    safe_detail = scrub_sensitive_text(detail)[:200]
    logging.getLogger("autobooker.security").critical(
        "CANARY_INTRUSION_ALERT event=%s detail=%s",
        safe_event,
        safe_detail,
    )


def decrypt_secret(token: str, *, context_aad: str = "global") -> str:
    """Decrypt a secret produced by encrypt_secret (supports v3 split RSA+AES-GCM, v2, and v1)."""
    if token.startswith("v3:"):
        priv_pem = os.environ.get("WORKER_PRIVATE_KEY_PEM", "").strip()
        if not priv_pem:
            raise SplitKeyDecryptionError(
                "WORKER_PRIVATE_KEY_PEM is required to decrypt split-key v3 secrets."
            )
        priv_pw = os.environ.get("WORKER_PRIVATE_KEY_PASSPHRASE") or None
        priv = _load_worker_private_key(priv_pem, priv_pw)
        if priv is None:
            raise SplitKeyDecryptionError("WORKER_PRIVATE_KEY_PEM could not be loaded.")
        raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        if len(raw) < 16:
            raise ValueError("Malformed v3 secret envelope.")
        (wrapped_len,) = struct.unpack("!H", raw[:2])
        if len(raw) < 2 + wrapped_len + 12 + 16:
            raise ValueError("Truncated v3 secret envelope.")
        wrapped_dek = raw[2 : 2 + wrapped_len]
        nonce = raw[2 + wrapped_len : 2 + wrapped_len + 12]
        ct = raw[2 + wrapped_len + 12 :]
        aad_bytes = context_aad.encode("utf-8")
        dek_buf = bytearray(
            priv.decrypt(
                wrapped_dek,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=aad_bytes,
                ),
            )
        )
        try:
            return (
                AESGCM(bytes(dek_buf))
                .decrypt(nonce, ct, b"v3|" + aad_bytes)
                .decode("utf-8")
            )
        finally:
            _zero_bytearray(dek_buf)

    if token.startswith("v2:"):
        key = _derive_subkey(b"credential-aesgcm-v1")
        raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        return AESGCM(key).decrypt(nonce, ct, context_aad.encode("utf-8")).decode("utf-8")

    # Legacy v1 fallback
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(get_master_key()).decrypt(nonce, ct, None).decode("utf-8")


_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
        "Bearer [REDACTED]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        re.compile(r"(?<!\d)(?:\+?91[- ]?)?[6-9]\d{4}[- ]?\d{5}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
    (
        re.compile(
            r'(["\']?(?:otp|otp_code|passphrase|password|dashboard_passphrase|secret|cron_secret|storage_state)["\']?\s*[:=]\s*["\']?)[^"\',\s}&]+',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)


def scrub_sensitive_text(text: str) -> str:
    """Scrub tokens, JWTs, PEM keys, emails, phone numbers, and credential fields from logs."""
    cleaned = text
    for pattern, repl in _REDACT_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    return cleaned


class SecretScrubbingFilter(logging.Filter):
    """Logging filter that strips PII and credentials before records hit stdout/stderr/files."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            scrubbed = scrub_sensitive_text(rendered)
            if scrubbed != rendered:
                record.msg = scrubbed
                record.args = ()
            elif isinstance(record.msg, str):
                record.msg = scrub_sensitive_text(record.msg)
            if record.exc_info and not record.exc_text:
                formatter = logging.Formatter()
                record.exc_text = scrub_sensitive_text(formatter.formatException(record.exc_info))
            elif record.exc_text:
                record.exc_text = scrub_sensitive_text(record.exc_text)
        except Exception:
            pass
        return True


def install_log_scrubber() -> None:
    """Attach SecretScrubbingFilter to root, uvicorn, httpx, and application loggers."""
    scrubber = SecretScrubbingFilter()
    for logger_name in (
        "",
        "autobooker",
        "autobooker.api",
        "autobooker.scheduler",
        "autobooker.spacebasic",
        "uvicorn",
        "uvicorn.error",
        "uvicorn.access",
        "httpx",
    ):
        target = logging.getLogger(logger_name)
        if not any(isinstance(flt, SecretScrubbingFilter) for flt in target.filters):
            target.addFilter(scrubber)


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


def create_enrollment_invite(
    *, identifier_hash: str = "", expires_hours: int = 24
) -> tuple[str, dict[str, Any]]:
    """Create a single-use HMAC-signed 1-on-1 enrollment invite token."""
    hours = max(1, min(168, int(expires_hours)))
    now = int(time.time())
    exp = now + hours * 3600
    jti = secrets.token_urlsafe(12)
    payload = {
        "jti": jti,
        "for": str(identifier_hash or ""),
        "iat": now,
        "exp": exp,
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    signing_key = _derive_subkey(b"enrollment-invite-v1")
    sig = hmac.new(signing_key, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}", payload


def verify_enrollment_invite(token: str) -> dict[str, Any] | None:
    """Validate signature and expiry of a 1-on-1 enrollment invite token."""
    if not token or "." not in token:
        return None
    encoded, sig = token.rsplit(".", 1)
    signing_key = _derive_subkey(b"enrollment-invite-v1")
    expected = hmac.new(signing_key, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8"))
        jti = str(payload["jti"])
        for_hash = str(payload.get("for") or "")
        iat = int(payload["iat"])
        exp = int(payload["exp"])
    except Exception:
        return None
    if not jti or iat > exp or exp < int(time.time()):
        return None
    return {"jti": jti, "for": for_hash, "iat": iat, "exp": exp}
