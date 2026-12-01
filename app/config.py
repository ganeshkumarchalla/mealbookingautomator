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

    tmp_dir = Path(tempfile.gettempdir()) / "campusmeal-data"
    tmp_dir.mkdir(parents=True, exist_ok=True)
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
MAX_CONCURRENT_RUNS = int(os.environ.get("MAX_CONCURRENT_RUNS", "3"))


def get_master_key() -> bytes:
    """Return a stable 32-byte key for HKDF subkeys (AES-GCM & HMAC)."""
    env_hex = os.environ.get("ENCRYPTION_MASTER_KEY", "").strip()
    if env_hex:
        raw = bytes.fromhex(env_hex)
        if len(raw) != 32:
            raise ValueError("ENCRYPTION_MASTER_KEY must be 64 hex characters (32 bytes).")
        return raw

    if SECRET_KEY_PATH.exists():
        raw = bytes.fromhex(SECRET_KEY_PATH.read_text(encoding="utf-8").strip())
        if len(raw) == 32:
            return raw

    raw = secrets.token_bytes(32)
    SECRET_KEY_PATH.write_text(raw.hex(), encoding="utf-8")
    if os.name == "posix":
        os.chmod(SECRET_KEY_PATH, 0o600)
    return raw
