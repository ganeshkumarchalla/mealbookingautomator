"""Application configuration, serverless path handling, and secret key management."""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path
from zoneinfo import ZoneInfo

BASE_DIR = Path(__file__).resolve().parent.parent
IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))


def _resolve_data_dir() -> Path:
    env_dir = os.environ.get("DATA_DIR", "").strip()
    if env_dir:
        p = Path(env_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p

    if not IS_VERCEL:
        local_dir = BASE_DIR / "data"
        try:
            local_dir.mkdir(parents=True, exist_ok=True)
            probe = local_dir / ".write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return local_dir
        except OSError:
            pass

    tmp_dir = Path(tempfile.gettempdir()) / f"campusmeal-data-{os.getuid() if hasattr(os, 'getuid') else 'local'}"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        st = tmp_dir.stat()
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise RuntimeError("Insecure temporary data directory ownership.")
        os.chmod(tmp_dir, 0o700)
    return tmp_dir


DATA_DIR = _resolve_data_dir()
DB_PATH = Path(os.environ.get("DB_PATH", DATA_DIR / "autobooker.db"))
SECRET_KEY_PATH = DATA_DIR / ".secret.key"

IST = ZoneInfo("Asia/Kolkata")
SPACEBASIC_API_BASE = "https://api.spacebasic.com"
SPACEBASIC_LOGIN_URL = "https://portal.spacebasic.com/login"
SPACEBASIC_BOOKING_URL = "https://portal.spacebasic.com/module/messmanager/bookings"

DEFAULT_BOOKING_HOUR = int(os.environ.get("BOOKING_HOUR_IST", "19"))
DEFAULT_BOOKING_MINUTE = int(os.environ.get("BOOKING_MINUTE_IST", "0"))
DEFAULT_VERIFY_HOUR = int(os.environ.get("VERIFY_HOUR_IST", "20"))
DEFAULT_VERIFY_MINUTE = int(os.environ.get("VERIFY_MINUTE_IST", "0"))
MAX_CONCURRENT_RUNS = int(os.environ.get("MAX_CONCURRENT_RUNS", "10"))
if not 1 <= MAX_CONCURRENT_RUNS <= 100:
    raise ValueError("MAX_CONCURRENT_RUNS must be between 1 and 100.")


def get_master_key() -> bytes:
    """Return a stable 32-byte key for HKDF subkeys (AES-GCM & HMAC)."""
    env_hex = os.environ.get("ENCRYPTION_MASTER_KEY", "").strip()
    if env_hex:
        try:
            raw = bytes.fromhex(env_hex)
        except ValueError as exc:
            raise ValueError("ENCRYPTION_MASTER_KEY must be 64 hexadecimal characters.") from exc
        if len(raw) != 32:
            raise ValueError("ENCRYPTION_MASTER_KEY must be 64 hex characters (32 bytes).")
        return raw

    if SECRET_KEY_PATH.exists():
        try:
            raw = bytes.fromhex(SECRET_KEY_PATH.read_text(encoding="utf-8").strip())
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"Cannot read the existing encryption key at {SECRET_KEY_PATH}; "
                "restore the key from backup before starting the service."
            ) from exc
        if len(raw) != 32:
            raise RuntimeError(
                f"The existing encryption key at {SECRET_KEY_PATH} is invalid; "
                "restore the key from backup before starting the service."
            )
        return raw

    # Create the key exactly once. If multiple workers start together, the loser
    # reads the winner's key instead of replacing it and orphaning stored secrets.
    raw = secrets.token_bytes(32)
    try:
        fd = os.open(SECRET_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return get_master_key()
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as key_file:
            key_file.write(raw.hex())
            key_file.flush()
            os.fsync(key_file.fileno())
    except Exception:
        SECRET_KEY_PATH.unlink(missing_ok=True)
        raise
    if os.name == "posix":
        os.chmod(SECRET_KEY_PATH, 0o600)
    return raw
