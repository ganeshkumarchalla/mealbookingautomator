"""FastAPI web server and hardened student API for SpaceBasic Meal Auto-Booker."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import logging
import os
import posixpath
import re
from datetime import date, datetime, timedelta
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

import anyio

from fastapi import Body, Cookie, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.config import BASE_DIR, IS_VERCEL, IST
from app.database import (
    add_student_login_alias,
    accept_student_policies,
    bump_student_session_version,
    consume_otp_jti,
    consume_rate_limit,
    database_backend_kind,
    delete_student,
    get_platform_stats,
    get_postgres_dsn,
    get_student_by_id,
    get_student_by_identifier,
    get_student_by_spacebasic_account,
    get_student_dashboard_bundle,
    get_booking_date_override,
    init_db,
    is_jti_consumed,
    list_booking_date_overrides,
    list_booking_runs,
    list_student_login_aliases,
    list_students_by_spacebasic_account,
    list_students_missing_sb_account,
    merge_student_accounts,
    normalize_identifier,
    normalize_login_alias,
    public_student_view,
    reset_student_passphrase_and_session,
    student_db_scope,
    privileged_db_scope,
    set_booking_date_override,
    update_student_passphrase_hash,
    update_student_preferences,
    update_student_residence_type,
    update_student_session,
    update_student_spacebasic_account,
    upsert_student,
)
from app.scheduler import (
    create_scheduler,
    execute_student_booking,
    get_next_run_times,
    run_batch_booking,
)
from app.policies import has_booking_policy_authorization
from app.security import (
    CANARY_DECOY_TOKEN_MARKER,
    SplitKeyDecryptionError,
    blind_spacebasic_account,
    compute_anon_id,
    create_enrollment_invite,
    create_session_token,
    decrypt_secret,
    derive_rate_limit_key,
    emit_canary_alert,
    encrypt_secret,
    has_split_worker_public_only,
    hash_passphrase,
    install_log_scrubber,
    is_worker_decrypt_capable,
    is_zero_pii_mode,
    needs_passphrase_rehash,
    verify_enrollment_invite,
    verify_passphrase,
    verify_session_token,
)
from app.spacebasic import (
    BookingPreferences,
    _verify_otp_state,
    complete_otp_login,
    run_spacebasic_booking,
    start_otp_login,
)

STATIC_DIR = BASE_DIR / "static"
SESSION_COOKIE_NAME = "sb_autobooker_session"
VALID_DIETS = ("non_veg", "eggetarian", "veg")
ENROLLMENTS_PAUSED_MESSAGE = (
    "New enrollments are stopped due to administrative concerns. "
    "We sincerely apologize for the inconvenience. Automated meal bookings "
    "continue on schedule for all already-enrolled students — please sign in if you have an account."
)


def new_enrollments_enabled() -> bool:
    """Return True only when ALLOW_NEW_ENROLLMENTS explicitly opts in to registrations."""
    return os.environ.get("ALLOW_NEW_ENROLLMENTS", "false").strip().lower() in (
        "1",
        "true",
        "yes",
    )
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "otp",
        "otp_code",
        "code",
        "token",
        "jwt",
        "access_token",
        "refresh_token",
        "password",
        "passphrase",
        "dashboard_passphrase",
        "secret",
        "cron_secret",
        "storage_state",
        "phone",
        "mobile",
        "email",
        "identifier",
        "key",
        "private_key",
        "worker_private_key_pem",
        "encryption_master_key",
    }
)


WEAK_PASSPHRASES = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "password",
        "qwerty",
        "000000",
        "111111",
        "abcdef",
        "pass123",
        "admin123",
    }
)


def _normalize_diet_priority(v: list[str]) -> list[str]:
    deduped = list(dict.fromkeys(v))
    for item in VALID_DIETS:
        if item not in deduped:
            deduped.append(item)
    return deduped


def _validate_passphrase_strength(v: str) -> str:
    trimmed = v.strip()
    if len(trimmed) < 6:
        raise ValueError("Dashboard passphrase must be at least 6 non-whitespace characters.")
    if trimmed.lower() in WEAK_PASSPHRASES:
        raise ValueError("Please choose a stronger dashboard passphrase.")
    return trimmed


def _verify_passphrase_compat(passphrase: str, stored_hash: str) -> bool:
    if verify_passphrase(passphrase, stored_hash):
        return True
    trimmed = passphrase.strip()
    if trimmed and trimmed != passphrase:
        return verify_passphrase(trimmed, stored_hash)
    return False


async def _hash_passphrase_async(passphrase: str) -> str:
    return await anyio.to_thread.run_sync(hash_passphrase, passphrase)


async def _verify_passphrase_async(passphrase: str, stored_hash: str) -> bool:
    return await anyio.to_thread.run_sync(_verify_passphrase_compat, passphrase, stored_hash)


async def _run_sync(fn, /, *args, **kwargs):
    """Run synchronous DB/rate-limit helpers on AnyIO's worker threadpool."""
    return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))


def _validate_trimmed_min(v: str, *, min_len: int, label: str) -> str:
    if len(v.strip()) < min_len:
        raise ValueError(f"{label} must be at least {min_len} non-whitespace characters.")
    return v


class StartOTPRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"]
    identifier: str = Field(..., min_length=5, max_length=160)
    purpose: Literal["enroll", "forgot_passphrase", "reconnect", "link"] = "enroll"
    invite_token: str | None = Field(default=None, min_length=16, max_length=512)

    @field_validator("identifier")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()


class ResetPassphraseOTPRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    otp_session_id: str = Field(..., min_length=8, max_length=512)
    otp_code: str = Field(..., min_length=4, max_length=12)
    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"]
    identifier: str = Field(..., min_length=5, max_length=160)
    new_dashboard_passphrase: str = Field(..., min_length=6, max_length=128)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=4, label="OTP code").strip()

    @field_validator("identifier")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()

    @field_validator("new_dashboard_passphrase")
    @classmethod
    def validate_passphrase(cls, v: str) -> str:
        return _validate_passphrase_strength(v)


class EnrollOTPRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    otp_session_id: str = Field(..., min_length=8, max_length=512)
    otp_code: str = Field(..., min_length=4, max_length=12)
    full_name: str = Field(..., min_length=2, max_length=80)
    residence_type: Literal["v_hostel", "day_scholar", "outside_hostel_pg"]
    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"]
    identifier: str = Field(..., min_length=5, max_length=160)
    dashboard_passphrase: str = Field(..., min_length=6, max_length=128)
    book_breakfast: bool = True
    book_lunch: bool = True
    book_dinner: bool = True
    diet_priority: list[Literal["non_veg", "eggetarian", "veg"]] = Field(
        default_factory=lambda: ["non_veg", "eggetarian", "veg"]
    )
    only_if_non_veg_or_egg: bool = False
    verify_enabled: bool = True
    terms_accepted: bool
    schedule_policy_accepted: bool
    electronic_signature_name: str = Field(..., min_length=2, max_length=80)
    invite_token: str | None = Field(default=None, min_length=16, max_length=512)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=4, label="OTP code").strip()

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=2, label="Full Name").strip()

    @field_validator("electronic_signature_name")
    @classmethod
    def validate_signature_name(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=2, label="Electronic signature").strip()

    @field_validator("identifier")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()

    @field_validator("diet_priority")
    @classmethod
    def validate_priority(cls, v: list[str]) -> list[str]:
        return _normalize_diet_priority(v)

    @field_validator("dashboard_passphrase")
    @classmethod
    def validate_passphrase(cls, v: str) -> str:
        return _validate_passphrase_strength(v)

    @model_validator(mode="after")
    def validate_consent_and_signature(self) -> "EnrollOTPRequest":
        if not self.terms_accepted or not self.schedule_policy_accepted:
            raise ValueError("Both Terms and Schedule Policy acceptance are required.")
        normalize_name = lambda value: " ".join(value.split()).casefold()
        if normalize_name(self.electronic_signature_name) != normalize_name(self.full_name):
            raise ValueError("Electronic signature must match your enrolled full name.")
        return self


class AcceptPoliciesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    terms_accepted: bool
    schedule_policy_accepted: bool


class HolidayBookingPauseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    paused: bool
    booking_date: str | None = Field(default=None, max_length=32)
    day_scholar_paused: bool | None = None
    outside_hostel_pg_paused: bool | None = None
    meals: list[Literal["breakfast", "lunch", "dinner"]] | None = None


class ReconnectOTPRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    otp_session_id: str = Field(..., min_length=8, max_length=512)
    otp_code: str = Field(..., min_length=4, max_length=12)
    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"]
    identifier: str = Field(..., min_length=5, max_length=160)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=4, label="OTP code").strip()

    @field_validator("identifier")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()


class LinkLoginIdentifierRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    otp_session_id: str = Field(..., min_length=8, max_length=512)
    otp_code: str = Field(..., min_length=4, max_length=12)
    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"]
    identifier: str = Field(..., min_length=5, max_length=160)
    dashboard_passphrase: str = Field(..., min_length=6, max_length=128)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=4, label="OTP code").strip()

    @field_validator("identifier")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str | None = Field(default=None, min_length=5, max_length=160)
    spacebasic_email: str | None = Field(default=None, min_length=5, max_length=160)
    dashboard_passphrase: str = Field(..., min_length=1, max_length=128)


class PreferencesUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str | None = Field(default=None, min_length=2, max_length=80)
    is_active: bool | None = None
    book_breakfast: bool | None = None
    book_lunch: bool | None = None
    book_dinner: bool | None = None
    diet_priority: list[Literal["non_veg", "eggetarian", "veg"]] | None = None
    only_if_non_veg_or_egg: bool | None = None
    verify_enabled: bool | None = None
    # Older cached clients included residence_type in the preferences PATCH.
    # Accept it for compatibility, while the route below enforces one-time
    # assignment and rejects any attempt to change an already stored value.
    residence_type: Literal["v_hostel", "day_scholar", "outside_hostel_pg"] | None = None

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_trimmed_min(v, min_len=2, label="Full Name").strip()

    @field_validator("diet_priority")
    @classmethod
    def validate_priority(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return _normalize_diet_priority(v)


class EnrolledOTPStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"] | None = None
    identifier: str | None = Field(default=None, min_length=5, max_length=160)

    @field_validator("identifier")
    @classmethod
    def validate_optional_ident(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()


class ResidenceTypeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    residence_type: Literal["v_hostel", "day_scholar", "outside_hostel_pg"]
    otp_session_id: str = Field(..., min_length=8, max_length=512)
    otp_code: str = Field(..., min_length=4, max_length=12)
    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"] | None = None
    identifier: str | None = Field(default=None, min_length=5, max_length=160)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=4, label="OTP code").strip()

    @field_validator("identifier")
    @classmethod
    def validate_optional_ident(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()

class ChangePassphraseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_passphrase: str = Field(..., min_length=1, max_length=128)
    new_passphrase: str = Field(..., min_length=6, max_length=128)

    @field_validator("new_passphrase")
    @classmethod
    def validate_new_passphrase(cls, v: str) -> str:
        return _validate_passphrase_strength(v)


class DeleteAccountRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dashboard_passphrase: str = Field(..., min_length=1, max_length=128)
    otp_session_id: str = Field(..., min_length=8, max_length=512)
    otp_code: str = Field(..., min_length=4, max_length=12)
    login_method: Literal["email_otp", "mobile_sms", "mobile_whatsapp"] | None = None
    identifier: str | None = Field(default=None, min_length=5, max_length=160)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_code(cls, v: str) -> str:
        return _validate_trimmed_min(v, min_len=4, label="OTP code").strip()

    @field_validator("identifier")
    @classmethod
    def validate_optional_ident(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_trimmed_min(v, min_len=5, label="Identifier").strip()


class InviteCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    invite_token: str = Field(..., min_length=16, max_length=512)


class CreateInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(default="", max_length=160)
    expires_hours: int = Field(default=24, ge=1, le=168)


class InternalWorkerRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    student_id: int = Field(..., ge=1)
    trigger_type: Literal["manual_test"] = "manual_test"


def create_app(
    *,
    db_path: Path | None = None,
    enable_scheduler: bool | None = None,
) -> FastAPI:
    if IS_VERCEL and db_path is None:
        if not os.environ.get("ENCRYPTION_MASTER_KEY", "").strip():
            raise RuntimeError(
                "Configure a stable ENCRYPTION_MASTER_KEY on Vercel so saved credentials "
                "remain decryptable across invocations."
            )

    if enable_scheduler is None:
        enable_scheduler = not IS_VERCEL

    def _ensure_local_db_ready() -> None:
        # SQLite schemas initialize instantaneously; PostgreSQL initializes lazily on first DB access
        # so edge/HTML cold starts never block on a remote DDL handshake.
        if db_path is not None or not get_postgres_dsn():
            init_db(db_path=db_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        _ensure_local_db_ready()
        scheduler = create_scheduler() if enable_scheduler else None
        if scheduler is not None:
            scheduler.start()
        app.state.scheduler = scheduler
        app.state.db_path = db_path
        try:
            yield
        finally:
            if scheduler is not None:
                scheduler.shutdown(wait=False)

    app = FastAPI(
        title="SpaceBasic Meal Auto-Booker",
        description="Automated daily SpaceBasic meal booking after 6:00 PM IST (6:15 PM – 8:30 PM IST).",
        version="2.1.0",
        lifespan=lifespan,
        docs_url=None if IS_VERCEL else "/docs",
        redoc_url=None if IS_VERCEL else "/redoc",
        openapi_url=None if IS_VERCEL else "/openapi.json",
        telemetry={
            "tracing": False,
            "metrics": False,
            "logs": False,
            "operation_spans": False,
        },
    )
    app.add_middleware(GZipMiddleware, minimum_size=512)
    install_log_scrubber()
    # Eagerly initialize local state & SQLite so serverless runtimes that skip ASGI lifespan work cleanly.
    _ensure_local_db_ready()
    _BACKGROUND_TASKS: set[asyncio.Task] = set()

    def _spawn_background_task(coro) -> None:
        task = asyncio.create_task(coro)
        _BACKGROUND_TASKS.add(task)
        task.add_done_callback(_BACKGROUND_TASKS.discard)
    app.state.db_path = db_path

    def _is_https(request: Request) -> bool:
        if IS_VERCEL:
            proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
            if proto == "https":
                return True
        return request.url.scheme == "https"

    def _consume_real_otp_jti(otp_session_id: str) -> None:
        state = _verify_otp_state(otp_session_id)
        if state and state.get("jti"):
            if not consume_otp_jti(
                str(state["jti"]), float(state.get("exp") or 0), db_path=app.state.db_path
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="This OTP session was already used. Please request a new OTP.",
                )

    _TRUSTED_HOST_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::\d{1,5})?$")

    def _is_trusted_host(host_header: str) -> bool:
        if not host_header or not _TRUSTED_HOST_RE.fullmatch(host_header):
            return False
        hostname = (urlparse(f"http://{host_header}").hostname or "").lower()
        if not hostname:
            return False
        if hostname in {"localhost", "127.0.0.1", "testserver", "::1"}:
            return True
        vercel_env_hosts = {
            (urlparse(f"https://{os.environ.get(var, '').strip()}").hostname or "").lower()
            for var in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL")
            if os.environ.get(var, "").strip()
        }
        vercel_env_hosts.discard("")
        if hostname in vercel_env_hosts:
            return True
        if IS_VERCEL and not vercel_env_hosts and hostname.endswith(".vercel.app") and len(hostname) > len(".vercel.app"):
            return True
        render_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
        if render_host and hostname == render_host:
            return True
        extra_hosts = {
            (urlparse(f"http://{h.strip()}").hostname or h.strip()).lower()
            for h in os.environ.get("ALLOWED_HOSTS", "").split(",")
            if h.strip()
        }
        return hostname in extra_hosts

    def _apply_security_headers(request: Request, req_path: str, response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()"
        )
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["X-Download-Options"] = "noopen"
        response.headers["X-DNS-Prefetch-Control"] = "off"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if _is_https(request):
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "font-src 'self'; "
            "img-src 'self' data:; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if req_path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif response.status_code == 200 and (
            req_path.startswith("/static/") or req_path == "/favicon.ico"
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        elif response.status_code == 200 and req_path in (
            "/",
            "/connect",
            "/signin",
            "/forgot",
            "/dashboard",
            "/profile",
            "/profile/details",
            "/profile/link",
            "/profile/settings",
            "/profile/security",
        ):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        raw_path = request.url.path or "/"
        decoded_path = unquote(raw_path)
        collapsed_path = re.sub(r"/+", "/", decoded_path) if "\x00" not in decoded_path else "/"
        req_path = posixpath.normpath(collapsed_path).lower()
        if not req_path.startswith("/"):
            req_path = "/" + req_path

        async def _evaluate() -> Response:
            host_header = request.headers.get("host", "")
            if not _is_trusted_host(host_header):
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Host header."},
                )
            if request.method.upper() in {"TRACE", "TRACK", "CONNECT"}:
                return JSONResponse(
                    status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
                    content={"detail": "HTTP method not allowed."},
                )
            if "\x00" in decoded_path or "\\" in decoded_path or ".." in decoded_path.split("/"):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Blocked by application firewall."},
                )
            blocked_probes = (
                "/.env",
                "/.git",
                "/.aws",
                "/.ssh",
                "/.htaccess",
                "/.htpasswd",
                "/.ds_store",
                "/wp-admin",
                "/wp-login",
                "/xmlrpc.php",
                "/phpmyadmin",
                "/cgi-bin",
                "/actuator",
                "/server-status",
                "/vendor/phpunit",
            )
            if any(req_path.startswith(p) for p in blocked_probes) or any(
                seg.startswith(".") and seg != "." for seg in req_path.split("/")
            ):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "Blocked by application firewall."},
                )
            if req_path.startswith("/api/") and request.query_params:
                if any(k.strip().lower() in _SENSITIVE_QUERY_KEYS for k in request.query_params.keys()):
                    return JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Sensitive identifiers or secrets are forbidden in URL query parameters."},
                    )

            content_len = request.headers.get("content-length")
            if content_len and content_len.isdigit() and int(content_len) > 65536:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Request payload too large."},
                )
            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                chunks: list[bytes] = []
                body_size = 0
                async for chunk in request.stream():
                    body_size += len(chunk)
                    if body_size > 65536:
                        return JSONResponse(
                            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                            content={"detail": "Request payload too large."},
                        )
                    chunks.append(chunk)
                raw_body = b"".join(chunks)
                request._body = raw_body
                if (raw_body or request.headers.get("content-type")) and req_path.startswith("/api/"):
                    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
                    if ctype != "application/json":
                        return JSONResponse(
                            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                            content={"detail": "Unsupported Content-Type. Expected application/json."},
                        )

            # CSRF Origin / Sec-Fetch-Site / Referer validation for mutating requests
            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
                if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={"detail": "Cross-origin state-changing request blocked."},
                    )
                origin = request.headers.get("origin")
                referer = request.headers.get("referer")
                host = request.headers.get("host")
                raw_fwd_host = (
                    request.headers.get("x-forwarded-host", "").split(",")[0].strip()
                    if IS_VERCEL
                    else ""
                )
                fwd_host = raw_fwd_host if raw_fwd_host and _is_trusted_host(raw_fwd_host) else ""
                allowed_origins = {
                    o.strip().lower()
                    for o in os.environ.get("ALLOWED_ORIGINS", "").split(",")
                    if o.strip()
                }
                valid_hosts = {h.lower() for h in (host, fwd_host) if h}
                if origin:
                    origin_parsed = urlparse(origin)
                    origin_netloc = origin_parsed.netloc.lower()
                    scheme_ok = (
                        origin_parsed.scheme == "https"
                        if _is_https(request)
                        else origin_parsed.scheme in ("http", "https")
                    )
                    if (
                        not scheme_ok or origin_netloc not in valid_hosts
                    ) and origin.lower() not in allowed_origins:
                        return JSONResponse(
                            status_code=status.HTTP_403_FORBIDDEN,
                            content={"detail": "Cross-origin state-changing request blocked."},
                        )
                elif referer:
                    ref_parsed = urlparse(referer)
                    ref_origin = f"{ref_parsed.scheme}://{ref_parsed.netloc}".lower()
                    scheme_ok = (
                        ref_parsed.scheme == "https"
                        if _is_https(request)
                        else ref_parsed.scheme in ("http", "https")
                    )
                    if (
                        not ref_parsed.netloc
                        or not scheme_ok
                        or ref_parsed.netloc.lower() not in valid_hosts
                    ) and ref_origin not in allowed_origins:
                        return JSONResponse(
                            status_code=status.HTTP_403_FORBIDDEN,
                            content={"detail": "Cross-origin state-changing request blocked."},
                        )

            return await call_next(request)

        response = await _evaluate()
        return _apply_security_headers(request, req_path, response)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logging.getLogger("autobooker.api").exception("Unhandled server exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal error occurred. Please try again."},
        )

    def _client_ip(request: Request) -> str:
        if IS_VERCEL:
            for hdr in ("x-vercel-forwarded-for", "x-real-ip"):
                val = request.headers.get(hdr, "").strip()
                if val:
                    return val.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    def _enforce_rate_limit_key(key: str, max_hits: int, window_s: int) -> None:
        if not consume_rate_limit(
            derive_rate_limit_key(key),
            max_hits=max_hits,
            window_seconds=window_s,
            db_path=app.state.db_path,
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please wait a few minutes and try again.",
            )

    def _rate_limit_ident(identifier: str) -> str:
        val = identifier.strip()
        if "@" in val:
            return val.lower()
        digits = "".join(ch for ch in val if ch.isdigit())
        if len(digits) > 10 and digits.startswith("91"):
            return digits[-10:]
        return digits or val.lower()

    def _enforce_rate_limit(request: Request, bucket: str, max_hits: int, window_s: int) -> None:
        _enforce_rate_limit_key(f"{bucket}:{_client_ip(request)}", max_hits=max_hits, window_s=window_s)

    async def get_current_student(
        sb_autobooker_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME)
    ):
        if not sb_autobooker_session:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Please sign in to view your auto-booking dashboard.",
            )
        payload = verify_session_token(sb_autobooker_session)
        if not payload:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired or invalid. Please sign in again.",
            )
        with student_db_scope(int(payload["sid"])):
            student = await _run_sync(
                get_student_by_id,
                int(payload["sid"]),
                db_path=app.state.db_path,
                expected_session_version=int(payload.get("ver", 1)),
            )
            if not student:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Account not found or session revoked.",
                )
            with student_db_scope(int(student["id"])):
                yield student

    def _is_holiday_booking_admin(student: dict) -> bool:
        configured = os.environ.get("BOOKING_CONTROL_ADMIN_IDENTIFIERS", "")
        allowed = {
            normalize_login_alias(item)
            for item in re.split(r"[,;\s]+", configured)
            if item.strip()
        }
        if not allowed:
            return False
        with student_db_scope(student["id"]):
            account_identifiers = list_student_login_aliases(
                student["id"], db_path=app.state.db_path
            )
        account_identifiers.extend(
            [student.get("login_identifier", ""), student.get("spacebasic_email", "")]
        )
        expanded_allowed = {
            candidate
            for item in allowed
            for candidate in (item, compute_anon_id(item))
        }
        return bool(
            expanded_allowed.intersection(
                normalize_login_alias(item) if not str(item).startswith("anon_") else str(item).strip()
                for item in account_identifiers
                if item
            )
        )

    def _validate_invite_token(
        invite_token: str | None, *, norm_ident: str = ""
    ) -> dict | None:
        if not invite_token:
            return None
        inv = verify_enrollment_invite(invite_token)
        if not inv or is_jti_consumed(f"inv:{inv['jti']}", db_path=app.state.db_path):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This 1-on-1 enrollment invite link has expired or has already been used.",
            )
        if inv.get("for") and norm_ident:
            alias_ident = normalize_login_alias(norm_ident)
            if compute_anon_id(alias_ident) != inv["for"] and compute_anon_id(norm_ident.lower()) != inv["for"]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="This 1-on-1 invite link is assigned to a different email or mobile number.",
                )
        return inv

    def _today_booking_date_ist() -> str:
        return datetime.now(IST).date().isoformat()

    def _next_booking_date_ist() -> str:
        return (datetime.now(IST).date() + timedelta(days=1)).isoformat()

    def _resolve_admin_booking_date(raw_date: str | None) -> str:
        today_d = datetime.now(IST).date()
        if not raw_date or not raw_date.strip():
            return (today_d + timedelta(days=1)).isoformat()
        val = raw_date.strip().lower()
        if val == "today":
            return today_d.isoformat()
        if val == "tomorrow":
            return (today_d + timedelta(days=1)).isoformat()
        try:
            parsed = date.fromisoformat(val)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid booking date format. Use YYYY-MM-DD.",
            ) from exc
        if parsed < today_d or parsed > today_d + timedelta(days=14):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Booking date must be between today and 14 days ahead (IST).",
            )
        return parsed.isoformat()

    def _serialize_date_override(target_date: str, row: dict | None) -> dict:
        row = row or {}
        ds_paused = bool(row.get("day_scholar_paused"))
        pg_paused = bool(row.get("outside_hostel_pg_paused"))
        paused_meals = list(row.get("paused_meals") or []) if (ds_paused or pg_paused) else []
        return {
            "booking_date": target_date,
            "paused": ds_paused and pg_paused,
            "any_paused": ds_paused or pg_paused,
            "day_scholar_paused": ds_paused,
            "outside_hostel_pg_paused": pg_paused,
            "paused_meals": paused_meals,
        }

    def _set_session_cookie(request: Request, response: Response, student: dict) -> None:
        token = create_session_token(
            student["id"],
            student["login_identifier"],
            session_version=int(student.get("session_version") or 1),
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            secure=_is_https(request),
            max_age=7 * 24 * 3600,
        )

    @app.get("/robots.txt", include_in_schema=False)
    async def serve_robots() -> FileResponse:
        return FileResponse(STATIC_DIR / "robots.txt", media_type="text/plain")

    @app.get("/sitemap.xml", include_in_schema=False)
    async def serve_sitemap() -> FileResponse:
        return FileResponse(STATIC_DIR / "sitemap.xml", media_type="application/xml")

    @app.get("/", include_in_schema=False)
    @app.get("/connect", include_in_schema=False)
    @app.get("/signin", include_in_schema=False)
    @app.get("/forgot", include_in_schema=False)
    @app.get("/dashboard", include_in_schema=False)
    @app.get("/profile", include_in_schema=False)
    @app.get("/profile/details", include_in_schema=False)
    @app.get("/profile/link", include_in_schema=False)
    @app.get("/profile/settings", include_in_schema=False)
    @app.get("/profile/security", include_in_schema=False)
    async def serve_index(request: Request) -> FileResponse:
        # Only the public root landing page belongs in search results. The other
        # routes reuse this SPA shell for account flows and must stay out of indexes.
        headers = {}
        if request.url.path != "/":
            headers["X-Robots-Tag"] = "noindex, follow"
        return FileResponse(STATIC_DIR / "index.html", headers=headers)

    @app.get("/favicon.ico", include_in_schema=False)
    async def serve_favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    def _build_platform_meta(stats: dict | None = None) -> dict:
        db_backend = database_backend_kind(getattr(app.state, "db_path", None))
        database_persistent = db_backend == "postgres" or (
            db_backend == "sqlite" and not IS_VERCEL
        )
        return {
            "status": "ok" if database_persistent else "degraded",
            "runtime": "vercel" if IS_VERCEL else "server",
            "database": db_backend,
            "database_persistent": database_persistent,
            "timezone": "Asia/Kolkata",
            "enrollments_open": new_enrollments_enabled(),
            "enrollments_paused_message": "" if new_enrollments_enabled() else ENROLLMENTS_PAUSED_MESSAGE,
            "schedule": get_next_run_times(getattr(app.state, "scheduler", None)),
            "stats": stats if stats is not None else get_platform_stats(db_path=app.state.db_path),
        }

    @app.get("/api/health")
    def health() -> dict:
        meta = _build_platform_meta()
        meta["guarantee"] = {
            "allowed_page": "/module/messmanager/bookings",
            "allowed_reads": [
                "GET /api/v3/messmanager/mealsmenu",
                "GET /api/v3/permissions?section=mess",
                "GET /api/v3/uimenu/*",
            ],
            "allowed_writes": ["POST /api/v3/messmanager/rsvpmeal (Coming only)"],
            "blocked": [
                "Profile details, fees, payments, Razorpay/Easebuzz",
                "Gate pass, hostel room, attendance, grades, complaints",
                "Logout, password changes, meal cancellations (Not Coming)",
                "Beacons, WebSockets, EventSource, iframes, and default-deny unknown hosts",
            ],
        }
        return meta

    @app.get("/api/bootstrap")
    def bootstrap_state(
        sb_autobooker_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        """Load public stats, schedule, and (if signed in) dashboard data in one round trip."""
        payload = verify_session_token(sb_autobooker_session) if sb_autobooker_session else None
        if not payload:
            meta = _build_platform_meta()
            meta["authenticated"] = False
            return meta
        bundle = get_student_dashboard_bundle(
            int(payload["sid"]),
            session_version=int(payload.get("ver", 1)),
            include_stats=True,
            db_path=app.state.db_path,
        )
        meta = _build_platform_meta(stats=bundle["stats"])
        if not bundle["student"]:
            meta["authenticated"] = False
            return meta
        meta.update(
            {
                "authenticated": True,
                "student": public_student_view(bundle["student"]),
                "login_identifiers": bundle["login_identifiers"],
                "runs": bundle["runs"],
            }
        )
        return meta

    def _verify_cron_auth(request: Request) -> None:
        import hmac as _hmac

        cron_secret = os.environ.get("CRON_SECRET", "").strip()
        if not cron_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Configure CRON_SECRET before enabling scheduled booking endpoints.",
            )
        auth = request.headers.get("authorization", "").strip()
        scheme, _, token = auth.partition(" ")
        token_clean = token.strip()
        if CANARY_DECOY_TOKEN_MARKER in token_clean:
            emit_canary_alert("canary_decoy_cron_token", "Decoy cron token presented")
        if scheme.lower() != "bearer" or not _hmac.compare_digest(token_clean, cron_secret):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized cron trigger.",
            )

    def _authorize_and_limit_cron(request: Request) -> None:
        try:
            _verify_cron_auth(request)
        except HTTPException:
            _enforce_rate_limit(request, "cron_probe", max_hits=10, window_s=60)
            raise
        _enforce_rate_limit(request, "cron", max_hits=10, window_s=60)

    @app.api_route("/api/cron/book", methods=["GET", "POST"])
    async def cron_book(request: Request) -> dict:
        await _run_sync(_authorize_and_limit_cron, request)
        summary = await run_batch_booking("scheduled_book")
        return {"ok": True, "trigger": "scheduled_book", "summary": summary}

    @app.api_route("/api/cron/verify", methods=["GET", "POST"])
    async def cron_verify(request: Request) -> dict:
        await _run_sync(_authorize_and_limit_cron, request)
        summary = await run_batch_booking("scheduled_verify")
        return {"ok": True, "trigger": "scheduled_verify", "summary": summary}

    @app.api_route("/api/cron/catchup", methods=["GET", "POST"])
    async def cron_catchup(request: Request) -> dict:
        await _run_sync(_authorize_and_limit_cron, request)
        summary = await run_batch_booking("scheduled_catchup")
        return {"ok": True, "trigger": "scheduled_catchup", "summary": summary}

    def _extract_sb_account_from_session(storage_state_json: str) -> tuple[str, str]:
        try:
            sess = json.loads(storage_state_json or "{}")
        except Exception:
            return "", ""
        if not isinstance(sess, dict):
            return "", ""
        return str(sess.get("user_id") or "").strip(), str(sess.get("tenant_id") or "").strip()

    def _find_student_by_sb_identity(
        sb_user_id: str, sb_tenant_id: str, identifier: str
    ) -> dict | None:
        if not sb_user_id or not sb_tenant_id:
            return None
        match = get_student_by_spacebasic_account(
            sb_user_id, sb_tenant_id, db_path=app.state.db_path
        )
        if match is not None:
            return match
        for candidate in list_students_missing_sb_account(
            identifier, db_path=app.state.db_path
        ):
            ident = candidate.get("login_identifier") or candidate["spacebasic_email"]
            raw_state = ""
            for aad in dict.fromkeys(
                [f"sess:{ident}", f"sess:{candidate.get('spacebasic_email', '')}", "global"]
            ):
                if not aad:
                    continue
                try:
                    raw_state = decrypt_secret(
                        candidate["encrypted_storage_state"], context_aad=aad
                    )
                    break
                except Exception:
                    continue
            if not raw_state:
                continue
            cand_uid, cand_tid = _extract_sb_account_from_session(raw_state)
            blind_cand_uid, blind_cand_tid = blind_spacebasic_account(cand_uid, cand_tid)
            if blind_cand_uid and blind_cand_tid:
                update_student_spacebasic_account(
                    candidate["id"], blind_cand_uid, blind_cand_tid, db_path=app.state.db_path
                )
                if blind_cand_uid == sb_user_id and blind_cand_tid == sb_tenant_id:
                    return candidate
        return None

    def _extract_student_saved_sb_account(student: dict) -> tuple[str, str]:
        """Return (spacebasic_user_id, spacebasic_tenant_id) across stored columns or legacy session AADs."""
        sb_uid = str(student.get("spacebasic_user_id") or "").strip()
        sb_tid = str(student.get("spacebasic_tenant_id") or "").strip()
        if sb_uid and sb_tid:
            return sb_uid, sb_tid
        enc_state = student.get("encrypted_storage_state") or ""
        if not enc_state:
            return "", ""
        ident = student.get("login_identifier") or student.get("spacebasic_email") or ""
        for aad in dict.fromkeys(
            [f"sess:{ident}", f"sess:{student.get('spacebasic_email', '')}", "global"]
        ):
            if not aad or aad == "sess:":
                continue
            try:
                raw_state = decrypt_secret(enc_state, context_aad=aad)
            except Exception:
                continue
            cand_uid, cand_tid = _extract_sb_account_from_session(raw_state)
            if cand_uid and cand_tid:
                return cand_uid, cand_tid
        return "", ""

    @app.post("/api/spacebasic/otp/start")
    async def otp_start(
        request: Request,
        payload: StartOTPRequest,
        sb_autobooker_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        def _prepare_otp_start() -> str:
            if payload.purpose in ("reconnect", "link"):
                session_payload = (
                    verify_session_token(sb_autobooker_session)
                    if sb_autobooker_session
                    else None
                )
                if not session_payload:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Sign in before requesting a reconnect or link OTP.",
                    )
                with student_db_scope(int(session_payload["sid"])):
                    cur_student = get_student_by_id(
                        int(session_payload["sid"]), db_path=app.state.db_path
                    )
                if not cur_student or int(session_payload.get("ver", 1)) != int(
                    cur_student.get("session_version") or 1
                ):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Session expired or invalid. Please sign in again.",
                    )
            _enforce_rate_limit(request, "otp_start", max_hits=10, window_s=300)
            ident_val = normalize_identifier(payload.login_method, payload.identifier)
            if payload.purpose == "enroll":
                if not new_enrollments_enabled():
                    if not payload.invite_token:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail=ENROLLMENTS_PAUSED_MESSAGE,
                        )
                    _validate_invite_token(payload.invite_token, norm_ident=ident_val)
                existing = get_student_by_identifier(ident_val, db_path=app.state.db_path)
                if existing is not None:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="This email or mobile number is already enrolled. Please sign in or reset your passphrase instead.",
                    )
            _enforce_rate_limit_key(
                f"otp_start_ident:{_rate_limit_ident(ident_val)}", max_hits=5, window_s=600
            )
            return ident_val

        norm_ident = await _run_sync(_prepare_otp_start)
        start_kwargs: dict = {}
        if payload.purpose is not None:
            sig = inspect.signature(start_otp_login)
            if "purpose" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            ):
                start_kwargs["purpose"] = payload.purpose
        res = await start_otp_login(payload.login_method, payload.identifier, **start_kwargs)
        if not res.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=res.get("message", "Could not send SpaceBasic OTP."),
            )
        return res

    @app.post("/api/enrollment-invite/check")
    def check_enrollment_invite(
        request: Request, payload: InviteCheckRequest
    ) -> dict:
        _enforce_rate_limit(request, "invite_check", max_hits=20, window_s=300)
        try:
            inv = _validate_invite_token(payload.invite_token)
        except HTTPException as exc:
            return {"valid": False, "detail": exc.detail}
        if not inv:
            return {"valid": False, "detail": "Invite token missing."}
        return {
            "valid": True,
            "locked_to_account": bool(inv.get("for")),
            "expires_at": inv["exp"],
        }

    @app.post("/api/admin/enrollment-invite")
    def create_admin_enrollment_invite(
        request: Request,
        payload: CreateInviteRequest | None = Body(default=None),
        sb_autobooker_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        import hmac as _hmac

        _enforce_rate_limit(request, "admin_invite", max_hits=30, window_s=300)
        authorized = False
        auth_header = request.headers.get("authorization", "").strip()
        scheme, _, bearer_tok = auth_header.partition(" ")
        cron_secret = os.environ.get("CRON_SECRET", "").strip()
        if (
            scheme.lower() == "bearer"
            and cron_secret
            and _hmac.compare_digest(bearer_tok.strip(), cron_secret)
        ):
            authorized = True
        elif sb_autobooker_session:
            sess = verify_session_token(sb_autobooker_session)
            if sess:
                with student_db_scope(int(sess["sid"])):
                    cur_student = get_student_by_id(
                        int(sess["sid"]), db_path=app.state.db_path
                    )
                if cur_student and int(sess.get("ver", 1)) == int(
                    cur_student.get("session_version") or 1
                ) and _is_holiday_booking_admin(cur_student):
                    authorized = True
        if not authorized:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator authorization is required to generate 1-on-1 invites.",
            )
        req = payload or CreateInviteRequest()
        raw_target = req.identifier.strip()
        target_hash = ""
        if raw_target:
            alias = normalize_login_alias(raw_target)
            if not alias or len(alias) < 5:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Enter a valid email or 10-digit mobile number (or leave blank).",
                )
            target_hash = compute_anon_id(alias)
        token, meta = create_enrollment_invite(
            identifier_hash=target_hash, expires_hours=req.expires_hours
        )
        scheme = "https" if _is_https(request) else request.url.scheme
        raw_fwd_host = (
            request.headers.get("x-forwarded-host", "").split(",")[0].strip()
            if IS_VERCEL
            else ""
        )
        trusted_fwd_host = raw_fwd_host if raw_fwd_host and _is_trusted_host(raw_fwd_host) else ""
        host = trusted_fwd_host or request.headers.get("host", "").strip() or request.url.netloc
        base = f"{scheme}://{host}".rstrip("/")
        return {
            "invite_token": token,
            "invite_url": f"{base}/connect?invite={token}",
            "locked_to_account": bool(target_hash),
            "expires_at": meta["exp"],
            "expires_hours": req.expires_hours,
        }

    @app.post("/api/students/enroll-otp", status_code=status.HTTP_201_CREATED)
    async def enroll_student_otp(
        request: Request, payload: EnrollOTPRequest, response: Response
    ) -> dict:
        norm_ident = normalize_identifier(payload.login_method, payload.identifier)
        def _precheck_enroll() -> dict | None:
            inv_meta: dict | None = None
            if not new_enrollments_enabled():
                if not payload.invite_token:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=ENROLLMENTS_PAUSED_MESSAGE,
                    )
                inv_meta = _validate_invite_token(payload.invite_token, norm_ident=norm_ident)
            _enforce_rate_limit(request, "enroll", max_hits=10, window_s=300)
            existing = get_student_by_identifier(norm_ident, db_path=app.state.db_path)
            if existing is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="An account for this SpaceBasic email/mobile is already enrolled. Please sign in or reset your passphrase instead.",
                )
            otp_tok_key = hashlib.sha256(payload.otp_session_id.encode("utf-8")).hexdigest()[:16]
            _enforce_rate_limit_key(f"otp_verify:{otp_tok_key}", max_hits=8, window_s=300)
            return inv_meta

        invite_meta = await _run_sync(_precheck_enroll)

        otp_res = await complete_otp_login(
            payload.otp_session_id,
            payload.otp_code,
            expected_login_method=payload.login_method,
            expected_identifier=norm_ident,
            expected_purpose="enroll",
        )
        if not otp_res.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=otp_res.get("message", "OTP verification failed."),
            )
        passphrase_hash = await _hash_passphrase_async(payload.dashboard_passphrase)

        def _persist_enrollment() -> tuple[dict, dict]:
            _consume_real_otp_jti(payload.otp_session_id)
            sb_user_id, sb_tenant_id = _extract_sb_account_from_session(
                otp_res.get("storage_state_json", "")
            )
            stored_sb_uid, stored_sb_tid = blind_spacebasic_account(sb_user_id, sb_tenant_id)
            duplicate_sb = _find_student_by_sb_identity(
                stored_sb_uid, stored_sb_tid, norm_ident
            )
            if duplicate_sb is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This SpaceBasic account is already enrolled. Please sign in to your existing dashboard or use Forgot Passphrase.",
                )
            if invite_meta is not None:
                if not consume_otp_jti(
                    f"inv:{invite_meta['jti']}",
                    float(invite_meta["exp"]),
                    db_path=app.state.db_path,
                ):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="This 1-on-1 enrollment invite link was already used.",
                    )

            storage_aad_ident = compute_anon_id(norm_ident) if is_zero_pii_mode() else norm_ident
            try:
                lunch_only = payload.residence_type in {"day_scholar", "outside_hostel_pg"}
                created = upsert_student(
                    full_name=payload.full_name,
                    residence_type=payload.residence_type,
                    spacebasic_email=norm_ident,
                    encrypted_spacebasic_password="",  # nosec B106 - OTP enrollment intentionally stores no password
                    dashboard_passphrase_hash=passphrase_hash,
                    login_method=payload.login_method,
                    login_identifier=norm_ident,
                    encrypted_storage_state=encrypt_secret(
                        otp_res["storage_state_json"], context_aad=f"sess:{storage_aad_ident}"
                    ),
                    connection_status="connected",
                    book_breakfast=False if lunch_only else payload.book_breakfast,
                    book_lunch=True if lunch_only else payload.book_lunch,
                    book_dinner=False if lunch_only else payload.book_dinner,
                    diet_priority=[str(diet) for diet in payload.diet_priority],
                    only_if_non_veg_or_egg=payload.only_if_non_veg_or_egg,
                    verify_enabled=payload.verify_enabled,
                    spacebasic_user_id=sb_user_id,
                    spacebasic_tenant_id=sb_tenant_id,
                    terms_accepted=payload.terms_accepted,
                    schedule_policy_accepted=payload.schedule_policy_accepted,
                    electronic_signature_name=payload.electronic_signature_name,
                    db_path=app.state.db_path,
                )
            except Exception as exc:
                err_l = str(exc).lower()
                if "unique" in err_l or "duplicate" in err_l or "23505" in err_l:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="This SpaceBasic account is already enrolled. Please sign in to your existing dashboard or use Forgot Passphrase.",
                    ) from exc
                raise
            return created, get_platform_stats(db_path=app.state.db_path)

        student, platform_stats = await _run_sync(_persist_enrollment)
        _set_session_cookie(request, response, student)
        return {
            "student": public_student_view(student),
            "schedule": get_next_run_times(getattr(app.state, "scheduler", None)),
            "stats": platform_stats,
            "message": "Connected via SpaceBasic OTP! Meals are checked after 6:00 PM IST (6:15 PM, 7:00 PM, 7:30 PM, 8:00 PM check, and 8:30 PM final sweep). Weekend booking eligibility follows your residence type.",
        }

    @app.post("/api/auth/reset-passphrase-otp")
    async def reset_passphrase_with_otp(
        request: Request, payload: ResetPassphraseOTPRequest, response: Response
    ) -> dict:
        norm_ident = normalize_identifier(payload.login_method, payload.identifier)
        def _precheck_reset() -> None:
            _enforce_rate_limit(request, "reset_passphrase", max_hits=8, window_s=300)
            _enforce_rate_limit_key(
                f"reset_ident:{_rate_limit_ident(norm_ident)}", max_hits=8, window_s=900
            )
            otp_tok_key = hashlib.sha256(payload.otp_session_id.encode("utf-8")).hexdigest()[:16]
            _enforce_rate_limit_key(f"otp_verify:{otp_tok_key}", max_hits=8, window_s=300)

        await _run_sync(_precheck_reset)

        otp_res = await complete_otp_login(
            payload.otp_session_id,
            payload.otp_code,
            expected_login_method=payload.login_method,
            expected_identifier=norm_ident,
            expected_purpose="forgot_passphrase",
        )
        if not otp_res.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=otp_res.get("message", "OTP verification failed."),
            )
        new_pass_hash = await _hash_passphrase_async(payload.new_dashboard_passphrase)

        def _apply_reset() -> tuple[dict | None, dict, dict]:
            _consume_real_otp_jti(payload.otp_session_id)
            sb_user_id, sb_tenant_id = _extract_sb_account_from_session(
                otp_res.get("storage_state_json", "")
            )
            blind_uid, blind_tid = blind_spacebasic_account(sb_user_id, sb_tenant_id)
            found = get_student_by_identifier(norm_ident, db_path=app.state.db_path)
            if found is None:
                found = _find_student_by_sb_identity(
                    blind_uid, blind_tid, norm_ident
                )
            if found is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="No enrolled CampusMeal account found for this SpaceBasic account. Please connect as a new user first.",
                )

            primary_ident = found.get("login_identifier") or found["spacebasic_email"]
            existing_uid, existing_tid = _extract_student_saved_sb_account(found)
            if existing_uid and existing_tid and (
                existing_uid != blind_uid or existing_tid != blind_tid
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Verified SpaceBasic account does not match this CampusMeal profile.",
                )

            updated_row = reset_student_passphrase_and_session(
                found["id"],
                new_passphrase_hash=new_pass_hash,
                encrypted_storage_state=encrypt_secret(
                    otp_res["storage_state_json"], context_aad=f"sess:{primary_ident}"
                ),
                spacebasic_user_id=blind_uid,
                spacebasic_tenant_id=blind_tid,
                db_path=app.state.db_path,
            )
            add_student_login_alias(found["id"], norm_ident, db_path=app.state.db_path)
            for dup in list_students_by_spacebasic_account(
                blind_uid, blind_tid, db_path=app.state.db_path
            ):
                if dup["id"] != found["id"]:
                    merge_student_accounts(found["id"], dup["id"], db_path=app.state.db_path)
            bundle_data = get_student_dashboard_bundle(
                found["id"], include_stats=True, db_path=app.state.db_path
            )
            return updated_row, found, bundle_data

        updated, student, bundle = await _run_sync(_apply_reset)
        if updated:
            _set_session_cookie(request, response, updated)
        return {
            "student": public_student_view(bundle["student"] or updated or student),
            "login_identifiers": bundle["login_identifiers"],
            "runs": bundle["runs"],
            "schedule": get_next_run_times(getattr(app.state, "scheduler", None)),
            "stats": bundle["stats"],
            "message": "New dashboard passphrase saved! You are now signed in.",
        }

    @app.post("/api/students/enroll", status_code=status.HTTP_410_GONE)
    async def enroll_student_deprecated() -> dict:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Password-based SpaceBasic sign-in has been removed to eliminate password storage risk. Please connect with SpaceBasic OTP instead.",
        )

    @app.post("/api/auth/login")
    async def login_student(
        request: Request, payload: LoginRequest, response: Response
    ) -> dict:
        def _lookup_login_student() -> dict | None:
            _enforce_rate_limit(request, "login", max_hits=12, window_s=300)
            lookup_val = payload.identifier or payload.spacebasic_email or ""
            if not lookup_val:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Please enter your SpaceBasic Email or Mobile No.",
                )
            _enforce_rate_limit_key(
                f"login_ident:{_rate_limit_ident(lookup_val)}", max_hits=15, window_s=900
            )
            return get_student_by_identifier(lookup_val, db_path=app.state.db_path)

        student = await _run_sync(_lookup_login_student)
        if not student or not await _verify_passphrase_async(
            payload.dashboard_passphrase, student["dashboard_passphrase_hash"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid SpaceBasic Email/Mobile or dashboard passphrase.",
            )
        rehashed_hash: str | None = None
        if needs_passphrase_rehash(student["dashboard_passphrase_hash"]):
            matched_secret = (
                payload.dashboard_passphrase
                if await anyio.to_thread.run_sync(
                    verify_passphrase,
                    payload.dashboard_passphrase,
                    student["dashboard_passphrase_hash"],
                )
                else payload.dashboard_passphrase.strip()
            )
            rehashed_hash = await _hash_passphrase_async(matched_secret)

        def _finish_login() -> tuple[list[str], list[dict], dict]:
            with student_db_scope(student["id"]):
                if rehashed_hash is not None:
                    update_student_passphrase_hash(
                        student["id"],
                        rehashed_hash,
                        db_path=app.state.db_path,
                    )
                aliases_list = list_student_login_aliases(
                    student["id"], db_path=app.state.db_path
                )
                runs_list = list_booking_runs(student["id"], db_path=app.state.db_path)
            return aliases_list, runs_list, get_platform_stats(db_path=app.state.db_path)

        aliases, runs, platform_stats = await _run_sync(_finish_login)
        _set_session_cookie(request, response, student)
        return {
            "student": public_student_view(student),
            "login_identifiers": aliases,
            "runs": runs,
            "schedule": get_next_run_times(getattr(app.state, "scheduler", None)),
            "stats": platform_stats,
        }

    @app.post("/api/auth/logout")
    def logout_student(
        request: Request,
        response: Response,
        sb_autobooker_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        if sb_autobooker_session:
            payload = verify_session_token(sb_autobooker_session)
            if payload and payload.get("sid"):
                with student_db_scope(int(payload["sid"])):
                    bump_student_session_version(int(payload["sid"]), db_path=app.state.db_path)
        response.delete_cookie(
            SESSION_COOKIE_NAME,
            httponly=True,
            samesite="strict",
            secure=_is_https(request),
        )
        response.headers["Clear-Site-Data"] = '"cookies", "storage"'
        return {"ok": True}

    @app.get("/api/auth/status")
    def auth_status(
        sb_autobooker_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    ) -> dict:
        """Return a non-error auth hint so public page loads do not probe a protected route."""
        if not sb_autobooker_session:
            return {"authenticated": False}
        payload = verify_session_token(sb_autobooker_session)
        if not payload:
            return {"authenticated": False}
        with student_db_scope(int(payload["sid"])):
            student = get_student_by_id(
                int(payload["sid"]),
                db_path=app.state.db_path,
                expected_session_version=int(payload.get("ver", 1)),
            )
        if not student:
            return {"authenticated": False}
        return {"authenticated": True}

    @app.get("/api/me")
    def get_me(student: dict = Depends(get_current_student)) -> dict:
        bundle = get_student_dashboard_bundle(
            student["id"], include_stats=True, db_path=app.state.db_path
        )
        return {
            "student": public_student_view(bundle["student"] or student),
            "login_identifiers": bundle["login_identifiers"],
            "runs": bundle["runs"],
            "schedule": get_next_run_times(getattr(app.state, "scheduler", None)),
            "stats": bundle["stats"],
        }

    @app.get("/api/admin/holiday-booking")
    def get_holiday_booking_pause(
        booking_date: str | None = Query(default=None, max_length=32),
        student: dict = Depends(get_current_student),
    ) -> dict:
        if not _is_holiday_booking_admin(student):
            return {"available": False}
        today_date = _today_booking_date_ist()
        tomorrow_date = _next_booking_date_ist()
        target_date = _resolve_admin_booking_date(booking_date)
        max_date = (datetime.now(IST).date() + timedelta(days=14)).isoformat()
        with privileged_db_scope("background"):
            override = get_booking_date_override(
                target_date, db_path=app.state.db_path
            )
            today_row = (
                override
                if target_date == today_date
                else get_booking_date_override(today_date, db_path=app.state.db_path)
            )
            tomorrow_row = (
                override
                if target_date == tomorrow_date
                else get_booking_date_override(tomorrow_date, db_path=app.state.db_path)
            )
            upcoming_rows = list_booking_date_overrides(
                today_date, max_date, db_path=app.state.db_path
            )
        selected_state = _serialize_date_override(target_date, override)
        upcoming_active = [
            _serialize_date_override(r["booking_date"], r)
            for r in upcoming_rows
            if r.get("day_scholar_paused") or r.get("outside_hostel_pg_paused")
        ]
        return {
            "available": True,
            **selected_state,
            "today_date": today_date,
            "tomorrow_date": tomorrow_date,
            "max_date": max_date,
            "today": _serialize_date_override(today_date, today_row),
            "tomorrow": _serialize_date_override(tomorrow_date, tomorrow_row),
            "upcoming": upcoming_active,
        }

    @app.put("/api/admin/holiday-booking")
    def update_holiday_booking_pause(
        request: Request,
        payload: HolidayBookingPauseRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        _enforce_rate_limit(request, "holiday_booking_pause", max_hits=12, window_s=300)
        if not _is_holiday_booking_admin(student):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This control is available to the booking administrator only.",
            )
        today_date = _today_booking_date_ist()
        tomorrow_date = _next_booking_date_ist()
        target_date = _resolve_admin_booking_date(payload.booking_date)
        max_date = (datetime.now(IST).date() + timedelta(days=14)).isoformat()
        with privileged_db_scope("background"):
            existing = get_booking_date_override(target_date, db_path=app.state.db_path) or {}
            if payload.paused:
                new_ds = (
                    payload.day_scholar_paused
                    if payload.day_scholar_paused is not None
                    else True
                )
                new_pg = (
                    payload.outside_hostel_pg_paused
                    if payload.outside_hostel_pg_paused is not None
                    else True
                )
                if not new_ds and not new_pg:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Select Day Scholar, Outside Hostel / PG, or both to stop bookings.",
                    )
                if payload.meals is not None and not payload.meals:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Select at least one meal to stop.",
                    )
                target_meals = payload.meals or ["breakfast", "lunch", "dinner"]
            else:
                new_ds = (
                    payload.day_scholar_paused
                    if payload.day_scholar_paused is not None
                    else False
                )
                new_pg = (
                    payload.outside_hostel_pg_paused
                    if payload.outside_hostel_pg_paused is not None
                    else False
                )
                has_existing_pause = bool(
                    existing.get("day_scholar_paused") or existing.get("outside_hostel_pg_paused")
                )
                prev_meals = list(existing.get("paused_meals") or ["breakfast", "lunch", "dinner"])
                if payload.meals and has_existing_pause:
                    remaining = [m for m in prev_meals if m not in payload.meals]
                    if remaining:
                        if not new_ds and not new_pg:
                            new_ds = bool(existing.get("day_scholar_paused"))
                            new_pg = bool(existing.get("outside_hostel_pg_paused"))
                        target_meals = remaining
                    else:
                        new_ds = False
                        new_pg = False
                        target_meals = []
                else:
                    target_meals = (
                        prev_meals
                        if (has_existing_pause and (new_ds or new_pg))
                        else (["breakfast", "lunch", "dinner"] if (new_ds or new_pg) else [])
                    )
            override = set_booking_date_override(
                target_date,
                day_scholar_paused=new_ds,
                outside_hostel_pg_paused=new_pg,
                paused_meals=target_meals or ["breakfast", "lunch", "dinner"],
                db_path=app.state.db_path,
            )
            today_row = (
                override
                if target_date == today_date
                else get_booking_date_override(today_date, db_path=app.state.db_path)
            )
            tomorrow_row = (
                override
                if target_date == tomorrow_date
                else get_booking_date_override(tomorrow_date, db_path=app.state.db_path)
            )
            upcoming_rows = list_booking_date_overrides(
                today_date, max_date, db_path=app.state.db_path
            )

        selected_state = _serialize_date_override(target_date, override)
        upcoming_active = [
            _serialize_date_override(r["booking_date"], r)
            for r in upcoming_rows
            if r.get("day_scholar_paused") or r.get("outside_hostel_pg_paused")
        ]
        date_phrase = (
            "today"
            if target_date == today_date
            else ("tomorrow" if target_date == tomorrow_date else target_date)
        )
        groups = []
        if selected_state["day_scholar_paused"]:
            groups.append("Day Scholar")
        if selected_state["outside_hostel_pg_paused"]:
            groups.append("Outside Hostel / PG")
        meals_desc = (
            "all meals"
            if len(selected_state["paused_meals"]) >= 3
            else ", ".join(m.title() for m in selected_state["paused_meals"])
        )
        msg = (
            f"{' and '.join(groups)} bookings ({meals_desc}) are stopped for {date_phrase}. "
            "Already confirmed meals in SpaceBasic will remain booked."
            if groups
            else f"Scheduled bookings for {date_phrase} have been restored."
        )
        return {
            "available": True,
            **selected_state,
            "today_date": today_date,
            "tomorrow_date": tomorrow_date,
            "max_date": max_date,
            "today": _serialize_date_override(today_date, today_row),
            "tomorrow": _serialize_date_override(tomorrow_date, tomorrow_row),
            "upcoming": upcoming_active,
            "message": msg,
        }

    @app.post("/api/me/policies/accept")
    def accept_policies(
        payload: AcceptPoliciesRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        if not payload.terms_accepted or not payload.schedule_policy_accepted:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You must accept both the Terms and Schedule Policy to continue.",
            )
        updated = accept_student_policies(student["id"], db_path=app.state.db_path)
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Student account not found.",
            )
        return {
            "student": public_student_view(updated),
            "message": "Your acceptance of the current Terms and Schedule Policy has been recorded.",
        }

    @app.post("/api/me/reconnect-otp")
    async def reconnect_otp(
        request: Request,
        response: Response,
        payload: ReconnectOTPRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        identifier = normalize_identifier(payload.login_method, payload.identifier)
        def _precheck_reconnect() -> None:
            _enforce_rate_limit(request, "reconnect_otp", max_hits=10, window_s=300)
            otp_tok_key = hashlib.sha256(payload.otp_session_id.encode("utf-8")).hexdigest()[:16]
            _enforce_rate_limit_key(f"otp_verify:{otp_tok_key}", max_hits=8, window_s=300)
            aliases = set(list_student_login_aliases(student["id"], db_path=app.state.db_path))
            aliases.update(
                {
                    str(student.get("login_identifier") or "").lower(),
                    str(student.get("spacebasic_email") or "").lower(),
                }
            )
            def _phone_10(val: str) -> str:
                digits = "".join(ch for ch in val if ch.isdigit())
                return digits[-10:] if len(digits) > 10 and digits.startswith("91") else digits

            ident_low = identifier.lower()
            ident_matched = ident_low in aliases or compute_anon_id(ident_low) in aliases
            if not ident_matched and payload.login_method.startswith("mobile"):
                ident_digits = _phone_10(identifier)
                alias_digits = {_phone_10(a) for a in aliases if "@" not in a and not a.startswith("anon_") and _phone_10(a)}
                mobile_candidates = [ident_digits, f"+91{ident_digits}", f"91{ident_digits}", f"0{ident_digits}"] if ident_digits else []
                ident_matched = bool(
                    (ident_digits and ident_digits in alias_digits)
                    or any(compute_anon_id(mc) in aliases for mc in mobile_candidates)
                )
            if not ident_matched:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="This email or mobile number is not linked to your account.",
                )

        await _run_sync(_precheck_reconnect)
        otp_res = await complete_otp_login(
            payload.otp_session_id,
            payload.otp_code,
            expected_login_method=payload.login_method,
            expected_identifier=identifier,
            expected_purpose="reconnect",
        )
        if not otp_res.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=otp_res.get("message", "OTP verification failed."),
            )

        def _persist_reconnect() -> dict | None:
            _consume_real_otp_jti(payload.otp_session_id)
            ident = student.get("login_identifier") or student["spacebasic_email"]
            cur_uid, cur_tid = _extract_student_saved_sb_account(student)
            raw_new_uid, raw_new_tid = _extract_sb_account_from_session(
                otp_res.get("storage_state_json", "")
            )
            new_uid, new_tid = blind_spacebasic_account(raw_new_uid, raw_new_tid)
            if cur_uid and cur_tid and (new_uid != cur_uid or new_tid != cur_tid):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Verified SpaceBasic account does not match this profile.",
                )
            update_student_session(
                student["id"],
                encrypted_storage_state=encrypt_secret(
                    otp_res["storage_state_json"], context_aad=f"sess:{ident}"
                ),
                connection_status="connected",
                login_method=payload.login_method,
                db_path=app.state.db_path,
            )
            bump_student_session_version(student["id"], db_path=app.state.db_path)
            return get_student_by_id(student["id"], db_path=app.state.db_path)

        updated = await _run_sync(_persist_reconnect)
        if updated:
            _set_session_cookie(request, response, updated)
        return {
            "student": public_student_view(updated),  # type: ignore[arg-type]
            "message": "SpaceBasic session reconnected cleanly!",
        }

    @app.post("/api/me/link-login-identifier")
    async def link_login_identifier(
        request: Request,
        payload: LinkLoginIdentifierRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        identifier = normalize_identifier(payload.login_method, payload.identifier)
        def _precheck_link() -> None:
            _enforce_rate_limit(request, "link_identifier", max_hits=6, window_s=300)
            otp_tok_key = hashlib.sha256(payload.otp_session_id.encode("utf-8")).hexdigest()[:16]
            _enforce_rate_limit_key(f"otp_verify:{otp_tok_key}", max_hits=8, window_s=300)
            _enforce_rate_limit_key(
                f"link_ident:{_rate_limit_ident(identifier)}", max_hits=6, window_s=600
            )

        await _run_sync(_precheck_link)
        if not await _verify_passphrase_async(
            payload.dashboard_passphrase, student["dashboard_passphrase_hash"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="The dashboard passphrase does not match this account.",
            )

        otp_res = await complete_otp_login(
            payload.otp_session_id,
            payload.otp_code,
            expected_login_method=payload.login_method,
            expected_identifier=identifier,
            expected_purpose="link",
        )
        if not otp_res.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=otp_res.get("message", "OTP verification failed."),
            )

        def _consume_and_lookup_secondary() -> dict | None:
            _consume_real_otp_jti(payload.otp_session_id)
            existing = get_student_by_identifier(identifier, db_path=app.state.db_path)
            return existing if existing is not None and existing["id"] != student["id"] else None

        secondary_student = await _run_sync(_consume_and_lookup_secondary)
        if secondary_student and not await _verify_passphrase_async(
            payload.dashboard_passphrase,
            secondary_student["dashboard_passphrase_hash"],
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="The dashboard passphrase does not match the profile using that email or mobile number.",
            )

        primary_identifier = student.get("login_identifier") or student["spacebasic_email"]
        cur_uid, cur_tid = _extract_student_saved_sb_account(student)
        raw_v_uid, raw_v_tid = _extract_sb_account_from_session(
            otp_res.get("storage_state_json", "")
        )
        verified_uid, verified_tid = blind_spacebasic_account(raw_v_uid, raw_v_tid)
        if not cur_uid or not cur_tid or cur_uid != verified_uid or cur_tid != verified_tid:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This verified email or mobile number belongs to a different SpaceBasic account. Reconnect the existing account before linking sign-ins.",
            )

        def _persist_link() -> dict:
            if secondary_student and not merge_student_accounts(
                student["id"], secondary_student["id"], db_path=app.state.db_path
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Could not link the existing profile safely. No account data was changed.",
                )

            if not add_student_login_alias(
                student["id"], identifier, db_path=app.state.db_path
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="That email or mobile number is already linked to another CampusMeal account.",
                )

            updated = update_student_session(
                student["id"],
                encrypted_storage_state=encrypt_secret(
                    otp_res["storage_state_json"],
                    context_aad=f"sess:{primary_identifier}",
                ),
                connection_status="connected",
                db_path=app.state.db_path,
            )
            return {
                "student": public_student_view(updated),  # type: ignore[arg-type]
                "login_identifiers": list_student_login_aliases(
                    student["id"], db_path=app.state.db_path
                ),
                "runs": list_booking_runs(student["id"], db_path=app.state.db_path),
                "stats": get_platform_stats(db_path=app.state.db_path),
                "message": "Verified sign-in method linked. You can use either identifier with this dashboard passphrase.",
            }

        return await _run_sync(_persist_link)

    @app.patch("/api/me/preferences")
    def update_preferences(
        request: Request,
        payload: PreferencesUpdateRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        _enforce_rate_limit(request, "prefs_update", max_hits=20, window_s=300)
        if payload.residence_type is not None and payload.residence_type != student.get("residence_type"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Residence type changes require SpaceBasic OTP verification in Profile Settings.",
            )
        with student_db_scope(student["id"]):
            lunch_only = student.get("residence_type") in {"day_scholar", "outside_hostel_pg"}
            updated = update_student_preferences(
                student["id"],
                full_name=payload.full_name,
                is_active=payload.is_active,
                book_breakfast=False if lunch_only else payload.book_breakfast,
                book_lunch=True if lunch_only else payload.book_lunch,
                book_dinner=False if lunch_only else payload.book_dinner,
                diet_priority=payload.diet_priority,
                only_if_non_veg_or_egg=payload.only_if_non_veg_or_egg,
                verify_enabled=payload.verify_enabled,
                db_path=app.state.db_path,
            )

        return {
            "student": public_student_view(updated),  # type: ignore[arg-type]
            "message": "Preferences updated.",
        }

    def _resolve_enrolled_otp_channel(
        student: dict,
        *,
        submitted_method: str | None = None,
        submitted_identifier: str | None = None,
    ) -> tuple[str, str]:
        raw_identifier = str(
            student.get("login_identifier") or student.get("spacebasic_email") or ""
        ).strip()
        stored_method = str(student.get("login_method") or "").strip()
        aliases = list_student_login_aliases(student["id"], db_path=app.state.db_path)
        alias_set = {a.lower() for a in aliases} | {
            raw_identifier.lower(),
            str(student.get("spacebasic_email") or "").lower(),
        }
        alias_set.discard("")

        if submitted_identifier:
            chosen_method = (
                submitted_method
                if submitted_method in {"email_otp", "mobile_sms", "mobile_whatsapp"}
                else (
                    "email_otp"
                    if "@" in submitted_identifier
                    else (
                        stored_method
                        if stored_method in {"mobile_sms", "mobile_whatsapp"}
                        else "mobile_sms"
                    )
                )
            )
            norm_sub = normalize_identifier(chosen_method, submitted_identifier)
            sub_low = norm_sub.lower()
            candidates = {sub_low, compute_anon_id(sub_low)}
            if not any(c in alias_set for c in candidates):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Submitted identifier is not linked to this enrolled account.",
                )
            return chosen_method, norm_sub

        if raw_identifier.startswith("anon_"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Enter your enrolled SpaceBasic email or mobile number to receive a verification OTP.",
            )
        login_method = stored_method
        if login_method not in {"email_otp", "mobile_sms", "mobile_whatsapp"} or not raw_identifier:
            return "", ""
        if login_method == "email_otp" and "@" not in raw_identifier:
            email_alias = next((a for a in aliases if "@" in a), "")
            if email_alias:
                raw_identifier = email_alias
            else:
                login_method = "mobile_sms"
        elif login_method.startswith("mobile") and "@" in raw_identifier:
            phone_alias = next((a for a in aliases if "@" not in a), "")
            if phone_alias:
                raw_identifier = phone_alias
            else:
                login_method = "email_otp"
        return login_method, normalize_identifier(login_method, raw_identifier)

    async def _start_enrolled_account_otp(
        student: dict,
        *,
        purpose: str,
        ident_bucket: str,
        action_label: str,
        submitted_method: str | None = None,
        submitted_identifier: str | None = None,
    ) -> dict:
        def _prepare_start() -> tuple[str, str]:
            login_m, ident_v = _resolve_enrolled_otp_channel(
                student,
                submitted_method=submitted_method,
                submitted_identifier=submitted_identifier,
            )
            if not login_m or not ident_v:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Reconnect your enrolled SpaceBasic sign-in before requesting a {action_label} OTP.",
                )
            _enforce_rate_limit_key(
                f"{ident_bucket}:{_rate_limit_ident(ident_v)}",
                max_hits=4,
                window_s=600,
            )
            return login_m, ident_v

        login_method, identifier = await _run_sync(_prepare_start)
        start_kwargs: dict = {}
        sig = inspect.signature(start_otp_login)
        if "purpose" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            start_kwargs["purpose"] = purpose
        result = await start_otp_login(login_method, identifier, **start_kwargs)
        if not result.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result.get("message", "Could not send SpaceBasic OTP."),
            )
        return result

    async def _verify_enrolled_account_otp(
        student: dict,
        *,
        otp_session_id: str,
        otp_code: str,
        purpose: str,
        action_label: str,
        submitted_method: str | None = None,
        submitted_identifier: str | None = None,
    ) -> dict:
        def _prepare_verify() -> tuple[str, str]:
            login_m, ident_v = _resolve_enrolled_otp_channel(
                student,
                submitted_method=submitted_method,
                submitted_identifier=submitted_identifier,
            )
            if not login_m or not ident_v:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Reconnect your enrolled SpaceBasic sign-in before {action_label}.",
                )
            otp_tok_key = hashlib.sha256(otp_session_id.encode("utf-8")).hexdigest()[:16]
            _enforce_rate_limit_key(f"otp_verify:{otp_tok_key}", max_hits=8, window_s=300)
            return login_m, ident_v

        login_method, identifier = await _run_sync(_prepare_verify)
        otp_res = await complete_otp_login(
            otp_session_id,
            otp_code,
            expected_login_method=login_method,
            expected_identifier=identifier,
            expected_purpose=purpose,
        )
        if not otp_res.get("ok"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=otp_res.get("message", "OTP verification failed."),
            )
        await _run_sync(_consume_real_otp_jti, otp_session_id)

        raw_verified_uid, raw_verified_tid = _extract_sb_account_from_session(
            otp_res.get("storage_state_json", "")
        )
        verified_user_id, verified_tenant_id = blind_spacebasic_account(
            raw_verified_uid, raw_verified_tid
        )
        saved_user_id, saved_tenant_id = _extract_student_saved_sb_account(student)
        if (
            not saved_user_id
            or not saved_tenant_id
            or verified_user_id != saved_user_id
            or verified_tenant_id != saved_tenant_id
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"The verified SpaceBasic sign-in does not match this enrolled account. Reconnect the linked account before {action_label}.",
            )
        return otp_res

    @app.post("/api/me/residence-type")
    async def set_residence_type(
        request: Request,
        payload: ResidenceTypeUpdateRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        await _run_sync(_enforce_rate_limit, request, "residence_type_update", max_hits=6, window_s=300)
        await _verify_enrolled_account_otp(
            student,
            otp_session_id=payload.otp_session_id,
            otp_code=payload.otp_code,
            purpose="residence_change",
            action_label="changing residence type",
            submitted_method=payload.login_method,
            submitted_identifier=payload.identifier,
        )

        def _update_res() -> dict | None:
            with student_db_scope(student["id"]):
                res_row = update_student_residence_type(
                    student["id"], payload.residence_type, db_path=app.state.db_path
                )
                if res_row and payload.residence_type in {"day_scholar", "outside_hostel_pg"}:
                    res_row = update_student_preferences(
                        student["id"],
                        book_breakfast=False,
                        book_lunch=True,
                        book_dinner=False,
                        db_path=app.state.db_path,
                    )
                return res_row

        updated = await _run_sync(_update_res)
        if not updated:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Your account could not be found. Please sign in again.",
            )
        return {
            "student": public_student_view(updated),
            "message": "SpaceBasic OTP verified. Residence type updated.",
        }

    @app.post("/api/me/residence-type/otp/start")
    async def start_residence_type_otp(
        request: Request,
        payload: EnrolledOTPStartRequest | None = Body(default=None),
        student: dict = Depends(get_current_student),
    ) -> dict:
        await _run_sync(_enforce_rate_limit, request, "residence_otp_start", max_hits=6, window_s=300)
        return await _start_enrolled_account_otp(
            student,
            purpose="residence_change",
            ident_bucket="residence_otp_ident",
            action_label="residence",
            submitted_method=payload.login_method if payload else None,
            submitted_identifier=payload.identifier if payload else None,
        )

    @app.post("/api/me/change-passphrase")
    async def change_passphrase(
        request: Request,
        response: Response,
        payload: ChangePassphraseRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        await _run_sync(_enforce_rate_limit, request, "change_passphrase", max_hits=8, window_s=300)
        if not await _verify_passphrase_async(
            payload.current_passphrase, student["dashboard_passphrase_hash"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current dashboard passphrase is incorrect.",
            )
        new_hash = await _hash_passphrase_async(payload.new_passphrase)

        def _persist_passphrase() -> dict | None:
            update_student_passphrase_hash(
                student["id"],
                new_hash,
                db_path=app.state.db_path,
            )
            bump_student_session_version(student["id"], db_path=app.state.db_path)
            return get_student_by_id(student["id"], db_path=app.state.db_path)

        updated = await _run_sync(_persist_passphrase)
        if updated:
            _set_session_cookie(request, response, updated)
        return {
            "student": public_student_view(updated or student),
            "message": "Dashboard passphrase updated cleanly!",
        }

    @app.post("/api/me/run-now")
    async def run_now(
        request: Request,
        student: dict = Depends(get_current_student),
    ) -> dict:
        if not has_booking_policy_authorization(student):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Accept the current Terms and Schedule Policy before starting a booking.",
            )
        await _run_sync(_enforce_rate_limit, request, "run_now", max_hits=6, window_s=300)
        if has_split_worker_public_only():
            worker_url = os.environ.get("WORKER_INTERNAL_URL", "").strip()
            worker_secret = os.environ.get("WORKER_INTERNAL_SECRET", "").strip()
            if worker_url and worker_secret:
                import httpx

                try:
                    async with httpx.AsyncClient(timeout=60.0, follow_redirects=False) as client:
                        w_resp = await client.post(
                            f"{worker_url.rstrip('/')}/internal/worker/run-student",
                            json={"student_id": student["id"], "trigger_type": "manual_test"},
                            headers={"Authorization": f"Bearer {worker_secret}"},
                        )
                except httpx.HTTPError as exc:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail="Isolated worker could not be reached. Please try again shortly.",
                    ) from exc
                try:
                    w_data = (
                        w_resp.json()
                        if w_resp.headers.get("content-type", "").startswith("application/json")
                        else {}
                    )
                except ValueError:
                    w_data = {}
                if w_resp.status_code >= 400:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=w_data.get("detail", "Isolated worker rejected booking dispatch."),
                    )
                return w_data
            return {
                "queued": True,
                "status": "queued_for_worker",
                "duplicate_skipped": False,
                "message": "Booking queued for the isolated worker service (decryption keys are isolated from this web container).",
            }
        if IS_VERCEL:
            res = await execute_student_booking(
                student["id"],
                trigger_type="manual_test",
                db_path=app.state.db_path,
            )
            return {
                "queued": False,
                "status": res.get("status"),
                "duplicate_skipped": bool(res.get("duplicate_skipped", False)),
                "message": res.get("message", "Booking run completed."),
            }
        _spawn_background_task(
            execute_student_booking(
                student["id"],
                trigger_type="manual_test",
                db_path=app.state.db_path,
            )
        )
        return {
            "queued": True,
            "message": "Booking run started inside Meal-Only Sandbox. History will update shortly.",
        }

    @app.post("/api/me/delete/otp/start")
    async def start_delete_account_otp(
        request: Request,
        payload: EnrolledOTPStartRequest | None = Body(default=None),
        student: dict = Depends(get_current_student),
    ) -> dict:
        await _run_sync(_enforce_rate_limit, request, "delete_otp_start", max_hits=6, window_s=300)
        return await _start_enrolled_account_otp(
            student,
            purpose="delete_account",
            ident_bucket="delete_otp_ident",
            action_label="account deletion",
            submitted_method=payload.login_method if payload else None,
            submitted_identifier=payload.identifier if payload else None,
        )

    @app.delete("/api/me")
    async def delete_me(
        request: Request,
        response: Response,
        payload: DeleteAccountRequest,
        student: dict = Depends(get_current_student),
    ) -> dict:
        await _run_sync(_enforce_rate_limit, request, "delete_me", max_hits=5, window_s=300)
        if not await _verify_passphrase_async(
            payload.dashboard_passphrase, student["dashboard_passphrase_hash"]
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Dashboard passphrase is incorrect.",
            )
        await _verify_enrolled_account_otp(
            student,
            otp_session_id=payload.otp_session_id,
            otp_code=payload.otp_code,
            purpose="delete_account",
            action_label="deleting your account",
            submitted_method=payload.login_method,
            submitted_identifier=payload.identifier,
        )
        def _delete_and_stats() -> tuple[bool, dict]:
            deleted_ok = delete_student(student["id"], db_path=app.state.db_path)
            if not deleted_ok:
                return False, {}
            return True, get_platform_stats(db_path=app.state.db_path)

        deleted, platform_stats = await _run_sync(_delete_and_stats)
        if not deleted:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="This account could not be found. Refresh the page and sign in again.",
            )
        response.delete_cookie(
            SESSION_COOKIE_NAME,
            httponly=True,
            samesite="strict",
            secure=_is_https(request),
        )
        response.headers["Clear-Site-Data"] = '"cookies", "storage"'
        return {
            "deleted": True,
            "stats": platform_stats,
            "message": "Your account and linked sign-ins were disconnected.",
        }

    @app.post("/internal/worker/run-student")
    async def internal_worker_run_student(
        request: Request,
        payload: InternalWorkerRunRequest,
    ) -> dict:
        import hmac as _hmac

        if not is_worker_decrypt_capable():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This process does not hold WORKER_PRIVATE_KEY_PEM.",
            )
        expected_secret = os.environ.get("WORKER_INTERNAL_SECRET", "").strip()
        if not expected_secret:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="WORKER_INTERNAL_SECRET is not configured.",
            )
        auth = request.headers.get("authorization", "").strip()
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not _hmac.compare_digest(token.strip(), expected_secret):
            emit_canary_alert("unauthorized_internal_worker_probe", "Invalid bearer on internal worker endpoint")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized internal worker request.",
            )
        res = await execute_student_booking(
            payload.student_id,
            trigger_type=payload.trigger_type,
            db_path=app.state.db_path,
        )
        return {
            "queued": False,
            "status": res.get("status"),
            "duplicate_skipped": bool(res.get("duplicate_skipped", False)),
            "message": res.get("message", "Booking run completed."),
        }

    return app


app = create_app()
