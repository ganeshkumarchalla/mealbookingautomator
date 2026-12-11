"""SpaceBasic pure-HTTP REST client, OTP auth, and Meal-Only Firewall."""

from __future__ import annotations

import base64
import asyncio
import hashlib
import hmac
import json
import logging
import posixpath
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from app.config import IST, SPACEBASIC_API_BASE
from app.security import _derive_subkey

BLOCKED_THIRD_PARTY_DOMAINS = (
    "razorpay.com",
    "easebuzz.in",
    "google-analytics.com",
    "googletagmanager.com",
    "clarity.ms",
)

OTP_SESSION_TTL_SECONDS = 600
DEFAULT_COUNTRY_CODE = "+91"

SPACEBASIC_APP_ORIGIN = "https://uni.spacebasic.com"
SPACEBASIC_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def _spacebasic_client(timeout: float = 25.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        headers={
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-IN,en-US;q=0.9,en;q=0.8",
            "Origin": SPACEBASIC_APP_ORIGIN,
            "Referer": f"{SPACEBASIC_APP_ORIGIN}/",
            "User-Agent": SPACEBASIC_BROWSER_UA,
        },
    )
MAX_SPACEBASIC_RETRY_AFTER_SECONDS = 15

# httpx INFO logs include full request URLs, which contain SpaceBasic user IDs.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


def _retry_after_seconds(response: httpx.Response, fallback: float) -> float:
    """Read Retry-After seconds or HTTP date without retrying ahead of the server."""
    raw = response.headers.get("Retry-After", "").strip()
    if not raw:
        return fallback
    try:
        return max(0.0, float(raw))
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(raw)
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return fallback


@dataclass
class MealRow:
    row_index: int
    meal_name: str
    meal_date: str
    timings: str
    status_text: str
    is_booked: bool
    is_bookable: bool
    disabled_reason: str = ""
    meal_id: Any = None

    @property
    def category(self) -> str:
        return classify_meal_row(self.meal_name)[0]

    @property
    def diet(self) -> str:
        return classify_meal_row(self.meal_name)[1]


@dataclass
class BookingPreferences:
    book_breakfast: bool = True
    book_lunch: bool = True
    book_dinner: bool = True
    diet_priority: list[str] = field(
        default_factory=lambda: ["non_veg", "eggetarian", "veg"]
    )
    only_if_non_veg_or_egg: bool = False

    @property
    def enabled_categories(self) -> set[str]:
        cats: set[str] = set()
        if self.book_breakfast:
            cats.add("breakfast")
        if self.book_lunch:
            cats.add("lunch")
        if self.book_dinner:
            cats.add("dinner")
        return cats


def classify_meal_row(meal_name: str) -> tuple[str, str]:
    """Return (category, diet) for a SpaceBasic Meal Name string."""
    low = meal_name.strip().lower()

    if "breakfast" in low:
        category = "breakfast"
    elif "lunch" in low:
        category = "lunch"
    elif "dinner" in low:
        category = "dinner"
    else:
        category = "other"

    if re.search(r"\bnon[\s\-_]*veg\b", low):
        diet = "non_veg"
    elif re.search(r"\b(?:eggs?|eggetarian)\b", low):
        diet = "eggetarian"
    elif re.search(r"\bveg\b", low):
        diet = "veg"
    else:
        diet = "other"

    return category, diet


def plan_tab_bookings(
    rows: list[MealRow], prefs: BookingPreferences
) -> dict[str, dict[str, Any]]:
    """
    Decide for each enabled meal category whether it is already booked,
    which row should be booked, or why it was skipped.
    """
    grouped: dict[str, list[MealRow]] = {"breakfast": [], "lunch": [], "dinner": []}
    for row in rows:
        if row.category in grouped:
            grouped[row.category].append(row)

    plan: dict[str, dict[str, Any]] = {}
    for cat in ("breakfast", "lunch", "dinner"):
        if cat not in prefs.enabled_categories:
            plan[cat] = {"action": "disabled_by_user", "row": None}
            continue

        cat_rows = grouped[cat]
        if not cat_rows:
            plan[cat] = {"action": "unavailable", "row": None}
            continue

        already = next((r for r in cat_rows if r.is_booked), None)
        if already is not None:
            plan[cat] = {"action": "already_booked", "row": already}
            continue

        bookable = [r for r in cat_rows if r.is_bookable]
        if not bookable:
            reason = next(
                (r.disabled_reason for r in cat_rows if r.disabled_reason),
                "Booking window closed or not yet open",
            )
            plan[cat] = {"action": "window_closed", "row": None, "reason": reason}
            continue

        candidates = bookable
        if prefs.only_if_non_veg_or_egg and cat in ("lunch", "dinner"):
            candidates = [r for r in bookable if r.diet in ("non_veg", "eggetarian")]
            if not candidates:
                plan[cat] = {
                    "action": "skipped_veg_only",
                    "row": None,
                    "reason": "Skipped because only Veg options were available",
                }
                continue

        ordered_rows: list[MealRow] = []
        seen_ids: set[int] = set()
        for target_diet in prefs.diet_priority:
            for r in candidates:
                if r.diet == target_diet and r.row_index not in seen_ids:
                    ordered_rows.append(r)
                    seen_ids.add(r.row_index)

        if not (prefs.only_if_non_veg_or_egg and cat in ("lunch", "dinner")):
            for r in candidates:
                if r.row_index not in seen_ids:
                    ordered_rows.append(r)
                    seen_ids.add(r.row_index)

        if ordered_rows:
            plan[cat] = {
                "action": "book",
                "row": ordered_rows[0],
                "fallback_rows": ordered_rows,
            }
        else:
            plan[cat] = {"action": "skipped_no_match", "row": None, "fallback_rows": []}

    return plan


def evaluate_meal_only_request(
    method: str, url: str, resource_type: str
) -> tuple[bool, str]:
    """
    Default-deny technical sandbox during meal booking:
    - Navigation: ONLY exact /module/messmanager/bookings document is permitted.
    - SpaceBasic API: ONLY GET /api/v3/messmanager/mealsmenu, GET /api/v3/uimenu/*,
      GET /api/v3/permissions?section=mess, and POST /api/v3/messmanager/rsvpmeal.
    - All profile, fees, payments, gatepass, complaints, attendance, logout,
      beacons, websockets, iframes, and third-party trackers are denied by default.
    """
    if not url or "\\" in url or any(ord(ch) < 32 for ch in url):
        return False, "blocked_malformed_url"

    parsed = urlparse(url)
    if parsed.username or parsed.password:
        return False, "blocked_url_userinfo"
    if parsed.port is not None and parsed.port != 443:
        return False, "blocked_non_https_port"

    host = (parsed.hostname or "").lower()
    raw_path = parsed.path or "/"
    decoded_path = unquote(raw_path)
    if "\\" in decoded_path or ".." in decoded_path.split("/"):
        return False, "blocked_path_traversal"
    path = posixpath.normpath(re.sub(r"/+", "/", decoded_path))
    if not path.startswith("/"):
        path = "/" + path

    upper_method = method.upper()
    rtype = resource_type.lower()

    if parsed.scheme != "https":
        return False, "blocked_unsupported_scheme"

    if any(host == d or host.endswith(f".{d}") for d in BLOCKED_THIRD_PARTY_DOMAINS):
        return False, "blocked_payment_or_analytics"

    if rtype in ("beacon", "websocket", "eventsource", "ping", "subframe"):
        return False, "blocked_exfiltration_channel"

    if host == "portal.spacebasic.com":
        if rtype == "document":
            if path.rstrip("/") == "/module/messmanager/bookings":
                return True, "allowed_mess_document"
            return False, "blocked_non_meal_navigation"
        if rtype in ("script", "stylesheet", "font", "image", "manifest", "other"):
            return True, "allowed_portal_asset"
        return False, "blocked_portal_non_asset"

    if host == "api.spacebasic.com":
        if upper_method == "OPTIONS":
            return True, "allowed_cors_preflight"
        if upper_method == "GET":
            if path.rstrip("/") == "/api/v3/messmanager/mealsmenu":
                return True, "allowed_mess_read"
            if path.startswith("/api/v3/uimenu/"):
                return True, "allowed_shell_menu"
            if path == "/api/v3/permissions":
                section = (parse_qs(parsed.query).get("section") or [""])[0].lower()
                if section == "mess":
                    return True, "allowed_mess_permissions"
                return False, "blocked_non_mess_permissions"
            return False, "blocked_non_meal_api_read"
        if upper_method == "POST":
            if path.rstrip("/") == "/api/v3/messmanager/rsvpmeal":
                return True, "allowed_meal_booking_write"
            return False, "blocked_non_meal_mutation"
        return False, "blocked_non_meal_mutation"

    if host in ("fonts.googleapis.com", "fonts.gstatic.com") and rtype in (
        "stylesheet",
        "font",
    ):
        return True, "allowed_font_asset"

    return False, "blocked_default_deny"


def is_safe_rsvp_payload(post_data: str | None) -> tuple[bool, str]:
    """Validate that a POST /api/v3/messmanager/rsvpmeal body strictly matches a Coming RSVP."""
    if not post_data:
        return False, "blocked_empty_rsvp_payload"
    try:
        parsed = json.loads(post_data)
    except Exception:
        return False, "blocked_unparseable_rsvp_payload"
    if not isinstance(parsed, dict):
        return False, "blocked_invalid_rsvp_payload"

    allowed_keys = {
        "mealid",
        "userid",
        "status",
        "createdby",
        "isspecial",
        "coming",
        "iscoming",
        "is_coming",
        "rsvpstatus",
    }
    lowered_keys = {str(k).strip().lower(): v for k, v in parsed.items()}
    if not set(lowered_keys).issubset(allowed_keys):
        return False, "blocked_unexpected_rsvp_keys"

    meal_id = lowered_keys.get("mealid")
    if meal_id is None or isinstance(meal_id, (dict, list, bool)) or str(meal_id).strip() == "":
        return False, "blocked_missing_meal_id"

    for k, v in lowered_keys.items():
        if isinstance(v, (dict, list)):
            return False, "blocked_nested_rsvp_value"
        if k in ("coming", "iscoming", "is_coming", "status", "rsvpstatus"):
            if v is True:
                continue
            if v is False or v is None:
                return False, "blocked_negative_rsvp_status"
            norm = str(v).strip().lower()
            if norm not in ("1", "true", "coming"):
                return False, "blocked_negative_rsvp_status"

    if not any(
        k in lowered_keys for k in ("coming", "iscoming", "is_coming", "status", "rsvpstatus")
    ):
        return False, "blocked_missing_rsvp_status"
    return True, "allowed_coming_payload"


class MealFirewallAudit:
    """Tracks all guarded API reads/writes and verifies Meal-Only policy before every call."""

    def __init__(self) -> None:
        self.allowed_api_calls: list[str] = []
        self.mutations_executed: list[str] = []
        self.blocked_requests: list[str] = []

    def assert_allowed(self, method: str, url: str, body: dict[str, Any] | None = None) -> None:
        allowed, reason = evaluate_meal_only_request(method, url, "xhr")
        parsed = urlparse(url)
        short = f"{method.upper()} {parsed.hostname}{parsed.path}"
        if not allowed:
            self.blocked_requests.append(f"{short} ({reason})")
            raise RuntimeError(f"Blocked by Meal-Only Firewall: {short} ({reason})")

        if method.upper() == "POST" and parsed.path.rstrip("/") == "/api/v3/messmanager/rsvpmeal":
            body_json = json.dumps(body) if body is not None else ""
            safe, b_reason = is_safe_rsvp_payload(body_json)
            if not safe:
                self.blocked_requests.append(f"{short} ({b_reason})")
                raise RuntimeError(f"Blocked by Meal-Only Firewall: {b_reason}")
            self.mutations_executed.append(short)
        elif method.upper() == "GET" and short not in self.allowed_api_calls:
            self.allowed_api_calls.append(short)

    def summary(self) -> dict[str, Any]:
        return {
            "meal_only_enforced": True,
            "allowed_api_calls": self.allowed_api_calls,
            "mutations_executed": self.mutations_executed,
            "blocked_requests_count": len(self.blocked_requests),
            "blocked_sample": self.blocked_requests[:10],
        }


# Stateless HMAC-signed single-use OTP session tokens
def _sign_otp_state(
    login_method: str,
    identifier: str,
    purpose: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "m": login_method,
        "id": identifier,
        "jti": secrets.token_hex(16),
        "exp": int(time.time()) + OTP_SESSION_TTL_SECONDS,
    }
    if purpose:
        payload["p"] = purpose
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    sig = hmac.new(
        _derive_subkey(b"otp-token-hmac-v1"),
        f"otp:{encoded}".encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{encoded}.{sig}"


def _verify_otp_state(token: str) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    encoded, sig = token.rsplit(".", 1)
    expected = hmac.new(
        _derive_subkey(b"otp-token-hmac-v1"),
        f"otp:{encoded}".encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def _is_jwt_expired(token: str, skew_seconds: int = 90) -> bool:
    try:
        part = token.split(".")[1]
        padded = part + "=" * (-len(part) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        exp = int(claims.get("exp", 0))
        return exp <= int(time.time()) + skew_seconds
    except Exception:
        return True


def _normalize_phone_digits(identifier: str) -> str:
    digits = "".join(ch for ch in identifier if ch.isdigit())
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    if len(digits) > 10 and digits.startswith("91"):
        return digits[-10:]
    return digits


def _decode_jwt_claims(jwt_token: str) -> dict[str, Any]:
    try:
        payload_part = jwt_token.split(".")[1]
        payload_part += "=" * (-len(payload_part) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload_part.encode("ascii")).decode("utf-8"))
        return decoded if isinstance(decoded, dict) else {}
    except Exception:
        return {}


def _try_extract_account_identity(data: dict[str, Any], jwt_token: str) -> tuple[str, str]:
    sources: list[dict[str, Any]] = []
    if isinstance(data, dict):
        sources.append(data)
        for key in ("user", "result", "data"):
            nested = data.get(key)
            if isinstance(nested, dict):
                sources.append(nested)
                nested_user = nested.get("user")
                if isinstance(nested_user, dict):
                    sources.append(nested_user)
    claims = _decode_jwt_claims(jwt_token)
    if claims:
        sources.append(claims)

    user_id = ""
    tenant_id = ""
    for source in sources:
        user_id = user_id or str(source.get("user_id") or source.get("userId") or "").strip()
        tenant_id = tenant_id or str(
            source.get("tenant_id")
            or source.get("tenantId")
            or source.get("college_id")
            or source.get("collegeId")
            or source.get("org_id")
            or source.get("orgId")
            or source.get("organization_id")
            or source.get("organizationId")
            or source.get("campus_id")
            or source.get("campusId")
            or ""
        ).strip()
    if not user_id:
        for source in sources:
            user_id = user_id or str(source.get("id") or source.get("sub") or "").strip()
    return user_id, tenant_id


def _extract_account_identity(data: dict[str, Any], jwt_token: str) -> tuple[str, str]:
    user_id, tenant_id = _try_extract_account_identity(data, jwt_token)
    if not user_id or not tenant_id:
        raise RuntimeError("SpaceBasic authentication response missing userId or tenantId.")
    return user_id, tenant_id


async def _resolve_account_identity(
    client: httpx.AsyncClient, data: dict[str, Any], jwt_token: str
) -> tuple[str, str]:
    """Resolve userId & tenantId from auth payload/JWT, falling back to /api/v3/user/info."""
    user_id, tenant_id = _try_extract_account_identity(data, jwt_token)
    claims = _decode_jwt_claims(jwt_token)
    has_explicit_uid = any(
        isinstance(src, dict) and (src.get("user_id") or src.get("userId"))
        for src in (
            data if isinstance(data, dict) else None,
            data.get("user") if isinstance(data, dict) else None,
            data.get("result") if isinstance(data, dict) else None,
            claims,
        )
    )
    if user_id and tenant_id and has_explicit_uid:
        return user_id, tenant_id

    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            resp = await client.get(
                f"{SPACEBASIC_API_BASE}/api/v3/user/info",
                headers={"Authorization": f"Bearer {jwt_token}"},
            )
            if resp.status_code == 200:
                info_data = resp.json() if resp.text else {}
                if isinstance(info_data, dict):
                    info_uid, info_tid = _try_extract_account_identity(info_data, jwt_token)
                    final_uid = info_uid or user_id
                    final_tid = info_tid or tenant_id
                    if final_uid and final_tid:
                        return final_uid, final_tid
            elif resp.status_code < 500:
                break
        except (httpx.HTTPError, ValueError) as exc:
            last_exc = exc
        if attempt == 0:
            await asyncio.sleep(0.3)

    if user_id and tenant_id:
        return user_id, tenant_id
    if last_exc is not None:
        raise RuntimeError("Failed to fetch SpaceBasic user identity after OTP login.") from last_exc
    raise RuntimeError("SpaceBasic authentication response missing userId or tenantId.")


async def _refresh_tokens(
    client: httpx.AsyncClient, session: dict[str, Any]
) -> dict[str, Any] | None:
    refresh_tok = session.get("refreshToken") or ""
    session_id = session.get("session_id") or ""
    if not refresh_tok or not session_id:
        return None
    try:
        resp = await client.get(
            f"{SPACEBASIC_API_BASE}/newaccesstoken",
            headers={
                "sessionId": str(session_id),
                "refresh": f"Refresh {refresh_tok}",
            },
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    new_jwt = data.get("jwt") or data.get("accessToken")
    if not new_jwt:
        return None
    updated = dict(session)
    updated["jwt"] = new_jwt
    if data.get("accessToken"):
        updated["accessToken"] = data["accessToken"]
    if data.get("refreshToken"):
        updated["refreshToken"] = data["refreshToken"]
    return updated


async def start_otp_login(
    login_method: str,
    identifier: str,
    *,
    purpose: str | None = None,
) -> dict[str, Any]:
    """Request an Email OTP or Mobile (SMS / WhatsApp) OTP directly via SpaceBasic API."""
    clean_ident = identifier.strip()
    async with _spacebasic_client(timeout=20.0) as client:
        try:
            if login_method == "email_otp":
                resp = await client.post(
                    f"{SPACEBASIC_API_BASE}/api/v3/send-otp",
                    params={"method": "email"},
                    json={
                        "phone": "",
                        "email": clean_ident.lower(),
                        "otpMethod": "email",
                        "countryCode": None,
                    },
                )
            elif login_method == "mobile_sms":
                phone = _normalize_phone_digits(clean_ident)
                resp = await client.post(
                    f"{SPACEBASIC_API_BASE}/api/v3/send-otp",
                    params={"method": "phone"},
                    json={
                        "phone": phone,
                        "email": "",
                        "otpMethod": "sms",
                        "countryCode": DEFAULT_COUNTRY_CODE,
                    },
                )
            elif login_method == "mobile_whatsapp":
                phone = _normalize_phone_digits(clean_ident)
                resp = await client.post(
                    f"{SPACEBASIC_API_BASE}/api/v3/send-whatsapp-otp",
                    json={
                        "phone": phone,
                        "email": "",
                        "otpMethod": "whatsapp",
                        "countryCode": DEFAULT_COUNTRY_CODE,
                    },
                )
            else:
                return {"ok": False, "message": f"Unsupported OTP method: {login_method}"}

            try:
                data = resp.json() if resp.text else {}
            except ValueError:
                data = {}
            if not isinstance(data, dict):
                data = {}
            if resp.status_code >= 400 or data.get("statusCode") == "F":
                msg = data.get("result") or data.get("longMessage") or data.get("message") or (
                    f"HTTP {resp.status_code}" if resp.status_code >= 400 else "OTP request failed."
                )
                return {"ok": False, "message": f"SpaceBasic OTP error: {msg}"}

            otp_token = _sign_otp_state(login_method, clean_ident, purpose=purpose)
            return {
                "ok": True,
                "otp_session_id": otp_token,
                "message": "OTP sent by SpaceBasic. Enter the code you received to connect your account.",
            }
        except httpx.TimeoutException:
            return {"ok": False, "message": "SpaceBasic timed out while sending the OTP. Please try again."}
        except Exception:
            return {"ok": False, "message": "Could not reach SpaceBasic to request an OTP. Please try again."}


async def complete_otp_login(
    otp_session_id: str,
    otp_code: str,
    *,
    expected_login_method: str | None = None,
    expected_identifier: str | None = None,
    expected_purpose: str | None = None,
) -> dict[str, Any]:
    """Verify OTP directly against SpaceBasic API and return encrypted-ready token bundle."""
    state = _verify_otp_state(otp_session_id)
    if not state:
        return {
            "ok": False,
            "message": "OTP session expired or invalid. Please request a new OTP.",
        }

    clean_otp = "".join(ch for ch in otp_code.strip() if ch.isdigit())
    if not clean_otp:
        return {"ok": False, "message": "Please enter the numeric OTP code."}

    method = state["m"]
    ident = state["id"]
    if expected_purpose is not None:
        token_purpose = state.get("p")
        if not token_purpose or token_purpose != expected_purpose:
            return {
                "ok": False,
                "message": "This OTP was requested for a different action. Please request a new OTP here.",
            }
    if expected_login_method is not None and method != expected_login_method:
        return {"ok": False, "message": "The OTP request method does not match."}
    if expected_identifier is not None:
        expected = expected_identifier.strip()
        actual = str(ident).strip()
        if method == "email_otp":
            matches = actual.lower() == expected.lower()
        else:
            matches = _normalize_phone_digits(actual) == _normalize_phone_digits(expected)
        if not matches:
            return {"ok": False, "message": "The OTP was requested for a different email or mobile number."}

    async with _spacebasic_client(timeout=20.0) as client:
        try:
            if method == "email_otp":
                resp = await client.post(
                    f"{SPACEBASIC_API_BASE}/api/v3/otp/verifyOtp/email",
                    json={"email": ident.lower(), "otp": clean_otp},
                )
            elif method == "mobile_sms":
                resp = await client.post(
                    f"{SPACEBASIC_API_BASE}/api/v3/otp/verifyOtp",
                    json={"mobile": _normalize_phone_digits(ident), "otp": clean_otp},
                )
            elif method == "mobile_whatsapp":
                resp = await client.post(
                    f"{SPACEBASIC_API_BASE}/api/v3/otp/whatsappotp",
                    json={"mobile": _normalize_phone_digits(ident), "otp": clean_otp},
                )
            else:
                return {"ok": False, "message": "Unsupported OTP method."}

            try:
                data = resp.json() if resp.text else {}
            except ValueError:
                data = {}
            if not isinstance(data, dict):
                data = {}
            result_obj = data.get("result")
            raw_jwt = (
                data.get("jwt")
                or (result_obj.get("jwt") if isinstance(result_obj, dict) else None)
                or ""
            )
            if not raw_jwt:
                acc_tok = data.get("accessToken")
                if isinstance(acc_tok, str) and acc_tok.count(".") == 2:
                    raw_jwt = acc_tok
            if resp.status_code >= 400 or data.get("statusCode") == "F" or not raw_jwt:
                msg = data.get("longMessage") or data.get("result") or data.get("message") or "Invalid or expired OTP."
                return {"ok": False, "message": f"SpaceBasic OTP verification failed: {msg}"}

            jwt_tok = str(raw_jwt)
            user_id, tenant_id = await _resolve_account_identity(client, data, jwt_tok)
            session = {
                "jwt": jwt_tok,
                "accessToken": data.get("accessToken", ""),
                "refreshToken": data.get("refreshToken", ""),
                "session_id": data.get("session_id", ""),
                "user_id": user_id,
                "tenant_id": tenant_id,
            }
            return {
                "ok": True,
                "message": "SpaceBasic connected via OTP!",
                "storage_state_json": json.dumps(session),
            }
        except httpx.TimeoutException:
            return {"ok": False, "message": "SpaceBasic timed out while verifying the OTP. Please try again."}
        except Exception as exc:
            logging.getLogger("autobooker.spacebasic").warning(
                "SpaceBasic OTP verification exception (%s)", type(exc).__name__
            )
            return {"ok": False, "message": "Could not verify OTP with SpaceBasic right now. Please try again."}


def _parse_meals_menu_payload(payload: dict[str, Any], meal_date: str) -> tuple[bool, str, list[MealRow]]:
    result = payload.get("result") or {}
    if int(result.get("isDisabled") or 0) != 0:
        return True, str(result.get("messDisabledMessage") or "Mess booking disabled"), []

    meals = result.get("meals") or []
    rows: list[MealRow] = []
    for idx, m in enumerate(meals):
        status_val = str(m.get("status", "")).strip().lower()
        is_booked = status_val in {"1", "true", "coming", "booked", "confirmed"}
        row_disabled = bool(m.get("isDisabled") or m.get("disableBooking"))
        disabled_msg = str(m.get("disabledMessage") or m.get("messDisabledMessage") or "")
        meal_id = m.get("mealId", m.get("meal_id", m.get("id")))
        if meal_id is None and not disabled_msg:
            disabled_msg = "The meal slot did not include a booking ID."
        rows.append(
            MealRow(
                row_index=idx,
                meal_name=str(m.get("mealName") or ""),
                meal_date=str(m.get("mealDate") or meal_date),
                timings=str(m.get("mealTiming") or ""),
                status_text="Coming" if is_booked else "-",
                is_booked=is_booked,
                is_bookable=(not is_booked and not row_disabled and meal_id is not None),
                disabled_reason=disabled_msg,
                meal_id=meal_id,
            )
        )
    return False, "", rows


async def run_spacebasic_booking(
    *,
    email: str = "",
    password: str = "",
    prefs: BookingPreferences,
    storage_state_json: str = "",
    verify_login_only: bool = False,
    skip_dates: set[str] | None = None,
    skip_meals_by_date: dict[str, set[str]] | None = None,
    schedule_skip_dates: set[str] | None = None,
    target_today_ist: date | None = None,
) -> dict[str, Any]:
    """
    Authenticate or restore tokens via SpaceBasic REST API, enforce the
    Meal-Only Firewall, and book/verify meals strictly via mealsmenu + rsvpmeal.
    """
    firewall = MealFirewallAudit()
    session: dict[str, Any] | None = None
    if storage_state_json:
        try:
            loaded = json.loads(storage_state_json)
            if (
                isinstance(loaded, dict)
                and loaded.get("jwt")
                and loaded.get("user_id")
                and loaded.get("tenant_id")
            ):
                session = loaded
        except Exception:
            session = None

    initial_session_json = json.dumps(session) if session else ""
    booked: list[dict[str, str]] = []
    already_booked: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    errors: list[str] = []
    tabs_summary: dict[str, Any] = {}

    async with _spacebasic_client(timeout=25.0) as client:
        try:
            # 1. Ensure valid JWT session (refresh or re-auth if needed).
            if session is not None and _is_jwt_expired(session["jwt"]):
                refreshed = await _refresh_tokens(client, session)
                session = refreshed if refreshed else None

            if session is None:
                return {
                    "status": "reauth_required",
                    "message": "Your SpaceBasic OTP session expired. Please reconnect once with a fresh OTP on your dashboard.",
                    "tabs": {},
                    "booked": [],
                    "already_booked": [],
                    "skipped": [],
                    "errors": ["SpaceBasic session expired; OTP reconnection required."],
                    "firewall": firewall.summary(),
                }

            if verify_login_only:
                return {
                    "status": "success",
                    "message": "SpaceBasic credentials verified and persistent session saved.",
                    "storage_state_json": json.dumps(session),
                    "tabs": {},
                    "booked": [],
                    "already_booked": [],
                    "skipped": [],
                    "errors": [],
                    "firewall": firewall.summary(),
                }

            user_id = session["user_id"]
            tenant_id = session["tenant_id"]

            async def _fetch_menu(date_str: str) -> httpx.Response:
                nonlocal session
                if session is None:
                    raise RuntimeError("Missing SpaceBasic session.")
                base_url = f"{SPACEBASIC_API_BASE}/api/v3/messmanager/mealsmenu"
                req_params = {
                    "userId": str(user_id),
                    "tenantId": str(tenant_id),
                    "mealDate": str(date_str),
                }
                firewall.assert_allowed("GET", f"{base_url}?mealDate={date_str}")
                auth_retried = False
                resp: httpx.Response | None = None
                attempt = 0
                while attempt < 3:
                    resp = await client.get(
                        base_url,
                        params=req_params,
                        headers={"Authorization": f"Bearer {session['jwt']}"},
                    )
                    if resp.status_code == 401 and not auth_retried:
                        auth_retried = True
                        refreshed = await _refresh_tokens(client, session)
                        if refreshed:
                            session = refreshed
                            continue
                    if resp.status_code == 429 and attempt < 2:
                        delay = _retry_after_seconds(resp, fallback=1.0 * (2**attempt))
                        if delay <= MAX_SPACEBASIC_RETRY_AFTER_SECONDS:
                            attempt += 1
                            await asyncio.sleep(delay)
                            continue
                    elif (resp.status_code in (408, 425) or resp.status_code >= 500) and attempt == 0:
                        attempt += 1
                        await asyncio.sleep(0.5)
                        continue
                    break
                if resp is None:
                    raise RuntimeError("Menu fetch did not produce a response.")
                return resp

            today_ist = target_today_ist or datetime.now(IST).date()
            targets = [
                ("Tomorrow", (today_ist + timedelta(days=1)).isoformat()),
                ("Today", today_ist.isoformat()),
            ]

            def rate_limited_result(label: str, date_str: str) -> dict[str, Any]:
                detail = "SpaceBasic rate limited this booking pass; it will retry on the next scheduled run."
                tabs_summary[label] = {
                    "state": "rate_limited",
                    "detail": detail,
                    "meals": [],
                }
                errors.append(f"{label} {date_str}: {detail}")
                return {
                    "status": "rate_limited",
                    "message": detail,
                    "tabs": tabs_summary,
                    "booked": booked,
                    "already_booked": already_booked,
                    "skipped": skipped,
                    "errors": errors,
                    "firewall": firewall.summary(),
                    "storage_state_json": json.dumps(session) if session else "",
                }

            for label, date_str in targets:
                if date_str in (schedule_skip_dates or set()):
                    detail = "This meal date is outside the residence booking schedule."
                    tabs_summary[label] = {"state": "schedule_blocked", "detail": detail, "meals": []}
                    skipped.append(
                        {
                            "tab": label,
                            "meal_date": date_str,
                            "status": "schedule_blocked",
                            "detail": detail,
                        }
                    )
                    continue
                paused_cats_for_date = {
                    str(c).strip().lower()
                    for c in ((skip_meals_by_date or {}).get(date_str) or set())
                }
                if date_str in (skip_dates or set()) or {
                    "breakfast",
                    "lunch",
                    "dinner",
                }.issubset(paused_cats_for_date):
                    detail = "Booking stopped by the administrator for this holiday."
                    tabs_summary[label] = {"state": "paused", "detail": detail, "meals": []}
                    skipped.append(
                        {
                            "tab": label,
                            "meal_date": date_str,
                            "status": "holiday_paused",
                            "detail": detail,
                        }
                    )
                    continue
                resp = await _fetch_menu(date_str)
                if resp.status_code == 401:
                    refreshed = await _refresh_tokens(client, session)
                    if refreshed:
                        session = refreshed
                        resp = await _fetch_menu(date_str)

                if resp.status_code == 401:
                    return {
                        "status": "reauth_required",
                        "message": "SpaceBasic session expired. Please reconnect once on your dashboard.",
                        "tabs": tabs_summary,
                        "booked": booked,
                        "already_booked": already_booked,
                        "skipped": skipped,
                        "errors": ["SpaceBasic returned 401 Unauthorized."],
                        "firewall": firewall.summary(),
                    }
                if resp.status_code == 429:
                    return rate_limited_result(label, date_str)

                resp.raise_for_status()
                try:
                    menu_payload = resp.json() if resp.text else {}
                except ValueError as exc:
                    raise RuntimeError("SpaceBasic returned a non-JSON meals menu response.") from exc
                if not isinstance(menu_payload, dict):
                    raise RuntimeError("SpaceBasic returned an unexpected meals menu format.")
                is_disabled, disabled_msg, rows = _parse_meals_menu_payload(menu_payload, date_str)
                if is_disabled:
                    tabs_summary[label] = {"state": "disabled", "detail": disabled_msg, "meals": []}
                    continue
                if not rows:
                    tabs_summary[label] = {"state": "no_records", "meals": []}
                    continue

                plan = plan_tab_bookings(rows, prefs)
                tab_meals: list[dict[str, str]] = []
                booked_any_on_tab = False

                for cat in ("breakfast", "lunch", "dinner"):
                    if cat in paused_cats_for_date:
                        item = {
                            "tab": label,
                            "category": cat,
                            "meal_date": date_str,
                            "status": "holiday_paused",
                            "detail": "Booking stopped by the administrator for this meal.",
                        }
                        skipped.append(item)
                        tab_meals.append(item)
                        continue
                    entry = plan[cat]
                    action = entry["action"]
                    row: MealRow | None = entry.get("row")

                    if action == "already_booked" and row is not None:
                        item = {
                            "tab": label,
                            "category": cat,
                            "meal_name": row.meal_name,
                            "meal_date": row.meal_date,
                            "status": "already_confirmed",
                        }
                        already_booked.append(item)
                        tab_meals.append(item)
                    elif action == "book":
                        fallback_rows: list[MealRow] = entry.get("fallback_rows") or (
                            [row] if row is not None else []
                        )
                        booked_item: dict[str, str] | None = None
                        last_err = ""
                        last_closed_detail = ""

                        for candidate in fallback_rows:
                            rsvp_url = f"{SPACEBASIC_API_BASE}/api/v3/messmanager/rsvpmeal"
                            rsvp_body = {
                                "mealId": candidate.meal_id,
                                "userId": str(user_id),
                                "status": "1",
                                "createdBy": str(user_id),
                                "isSpecial": 0,
                            }
                            firewall.assert_allowed("POST", rsvp_url, rsvp_body)
                            post_resp: httpx.Response | None = None
                            auth_retried = False
                            post_attempt = 0
                            while post_attempt < 3:
                                post_resp = await client.post(
                                    rsvp_url,
                                    json=rsvp_body,
                                    headers={"Authorization": f"Bearer {session['jwt']}"},
                                )
                                if post_resp.status_code == 401 and not auth_retried:
                                    auth_retried = True
                                    refreshed = await _refresh_tokens(client, session)
                                    if refreshed:
                                        session = refreshed
                                        continue
                                    break
                                if post_resp.status_code == 429 and post_attempt < 2:
                                    delay = _retry_after_seconds(
                                        post_resp, fallback=1.0 * (2**post_attempt)
                                    )
                                    if delay <= MAX_SPACEBASIC_RETRY_AFTER_SECONDS:
                                        post_attempt += 1
                                        await asyncio.sleep(delay)
                                        continue
                                elif (post_resp.status_code in (408, 425) or post_resp.status_code >= 500) and post_attempt < 2:
                                    post_attempt += 1
                                    await asyncio.sleep(0.5 * post_attempt)
                                    continue
                                break
                            if post_resp is None:
                                last_err = "SpaceBasic did not return a booking response."
                                break
                            if post_resp.status_code == 401:
                                return {
                                    "status": "reauth_required",
                                    "message": "SpaceBasic rejected the booking session. Reconnect your account to resume automatic booking.",
                                    "tabs": tabs_summary,
                                    "booked": booked,
                                    "already_booked": already_booked,
                                    "skipped": skipped,
                                    "errors": ["SpaceBasic returned 401 Unauthorized while booking."],
                                    "firewall": firewall.summary(),
                                }
                            if post_resp.status_code == 429:
                                return rate_limited_result(label, date_str)
                            try:
                                post_data = post_resp.json() if post_resp.text else {}
                            except ValueError:
                                post_data = {}
                            if not isinstance(post_data, dict):
                                post_data = {}
                            if 200 <= post_resp.status_code < 300 and post_data.get("statusCode") == "S":
                                booked_any_on_tab = True
                                booked_item = {
                                    "tab": label,
                                    "category": cat,
                                    "meal_name": candidate.meal_name,
                                    "meal_date": candidate.meal_date,
                                    "status": "booked",
                                    "detail": "Confirmed (Status: Coming)",
                                    "meal_id": candidate.meal_id,
                                }
                                booked.append(booked_item)
                                break

                            # A lost response or a simultaneous booking may still have
                            # succeeded. Check the slot before attempting a fallback meal.
                            check_resp = await _fetch_menu(date_str)
                            if check_resp.status_code == 200:
                                try:
                                    check_payload = check_resp.json() if check_resp.text else {}
                                except ValueError:
                                    check_payload = {}
                                _, _, check_rows = _parse_meals_menu_payload(
                                    check_payload if isinstance(check_payload, dict) else {},
                                    date_str,
                                )
                                if any(
                                    str(item.meal_id) == str(candidate.meal_id) and item.is_booked
                                    for item in check_rows
                                ):
                                    booked_any_on_tab = True
                                    booked_item = {
                                        "tab": label,
                                        "category": cat,
                                        "meal_name": candidate.meal_name,
                                        "meal_date": candidate.meal_date,
                                        "status": "already_confirmed",
                                        "detail": "The meal was already confirmed by SpaceBasic",
                                        "meal_id": candidate.meal_id,
                                    }
                                    already_booked.append(booked_item)
                                    break

                            err_txt = str(
                                post_data.get("result")
                                or post_data.get("message")
                                or f"HTTP {post_resp.status_code}"
                            )
                            err_low = err_txt.lower()
                            if any(word in err_low for word in ("lapsed", "begun", "disabled", "window closed", "cutoff")):
                                last_closed_detail = err_txt
                                break
                            if any(word in err_low for word in ("quota", "limit", "not available", "sold out", "slot full", "fully booked")):
                                last_err = err_txt
                                continue
                            last_err = err_txt
                            break

                        if booked_item is not None:
                            item = booked_item
                        elif last_closed_detail and not last_err:
                            item = {
                                "tab": label,
                                "category": cat,
                                "status": "window_closed",
                                "detail": last_closed_detail,
                            }
                            skipped.append(item)
                        else:
                            err_msg = last_err or last_closed_detail or "Booking failed"
                            errors.append(f"{label} {cat}: {err_msg}")
                            item = {
                                "tab": label,
                                "category": cat,
                                "meal_name": fallback_rows[0].meal_name if fallback_rows else cat,
                                "meal_date": date_str,
                                "status": "error",
                                "detail": err_msg,
                            }
                        tab_meals.append(item)
                    elif action in ("window_closed", "skipped_veg_only", "skipped_no_match"):
                        item = {
                            "tab": label,
                            "category": cat,
                            "status": action,
                            "detail": entry.get("reason", ""),
                        }
                        skipped.append(item)
                        tab_meals.append(item)

                # Re-verify booked status via GET mealsmenu after mutations.
                if booked_any_on_tab:
                    verify_resp = await _fetch_menu(date_str)
                    if verify_resp.status_code == 200:
                        try:
                            verify_payload = verify_resp.json() if verify_resp.text else {}
                        except ValueError:
                            verify_payload = {}
                        _, _, v_rows = _parse_meals_menu_payload(
                            verify_payload if isinstance(verify_payload, dict) else {},
                            date_str,
                        )
                        confirmed_ids = {str(r.meal_id) for r in v_rows if r.is_booked}
                        for b in booked:
                            if b["tab"] == label:
                                if str(b.get("meal_id")) in confirmed_ids:
                                    b["status"] = "confirmed"
                                    b["detail"] = "Confirmed by SpaceBasic booking list"
                                else:
                                    b["detail"] = "SpaceBasic accepted the booking; confirmation is pending refresh"
                    else:
                        for b in booked:
                            if b["tab"] == label:
                                b["detail"] = "SpaceBasic accepted the booking; verification could not refresh"

                tabs_summary[label] = {"state": "inspected", "meals": tab_meals}

            if errors and not booked:
                status = "error"
            elif errors:
                status = "partial"
            else:
                status = "success"

            summary_parts = []
            if booked:
                names = ", ".join(f"{b['meal_name']} ({b['meal_date']})" for b in booked)
                summary_parts.append(f"Booked {len(booked)}: {names}")
            if already_booked:
                by_date: dict[str, int] = {}
                for b in already_booked:
                    d = str(b.get("meal_date") or "upcoming")
                    by_date[d] = by_date.get(d, 0) + 1
                breakdown = ", ".join(f"{d}: {c}" for d, c in by_date.items())
                if booked:
                    summary_parts.append(f"Already confirmed ({len(already_booked)}: {breakdown})")
                else:
                    summary_parts.append(
                        f"All {len(already_booked)} upcoming meals already confirmed ({breakdown}) — no new booking needed"
                    )
            veg_skipped = [
                f"{s.get('category', '').title()} ({s.get('tab', '')})"
                for s in skipped
                if s.get("status") == "skipped_veg_only"
            ]
            if veg_skipped:
                summary_parts.append(
                    f"Skipped {', '.join(veg_skipped)} (Veg-only menu while 'Only book if Non-Veg/Egg' is enabled)"
                )
            holiday_items = [item for item in skipped if item.get("status") == "holiday_paused"]
            if holiday_items:
                holiday_dates = ", ".join(
                    sorted({str(item.get("meal_date") or item.get("tab") or "") for item in holiday_items if item.get("meal_date") or item.get("tab")})
                )
                summary_parts.append(
                    f"Holiday pause active for {holiday_dates or 'selected upcoming dates'}"
                )
            if not booked and not already_booked and not skipped:
                summary_parts.append("No open meal slots available right now")
            if errors:
                summary_parts.append(f"Errors: {'; '.join(errors)}")

            return {
                "status": status,
                "message": " | ".join(summary_parts),
                "storage_state_json": json.dumps(session),
                "tabs": tabs_summary,
                "booked": booked,
                "already_booked": already_booked,
                "skipped": skipped,
                "errors": errors,
                "firewall": firewall.summary(),
            }
        except Exception:
            logging.getLogger("autobooker.spacebasic").exception("SpaceBasic booking automation error")
            msg = "SpaceBasic booking automation encountered a temporary error. Please try again."
            if msg not in errors:
                errors.append(msg)
            current_session_json = json.dumps(session) if session else ""
            err_payload: dict[str, Any] = {
                "status": "partial" if booked else "error",
                "message": msg if not booked else f"Booked {len(booked)} meal(s) cleanly before hitting a temporary error.",
                "tabs": tabs_summary,
                "booked": booked,
                "already_booked": already_booked,
                "skipped": skipped,
                "errors": errors,
                "firewall": firewall.summary(),
            }
            if current_session_json and current_session_json != initial_session_json:
                err_payload["storage_state_json"] = current_session_json
            return err_payload
