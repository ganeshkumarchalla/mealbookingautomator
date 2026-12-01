"""SpaceBasic Playwright automation, all login methods, and meal-only firewall."""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from playwright.async_api import Browser, BrowserContext, Page, Route, async_playwright

from app.config import SPACEBASIC_BOOKING_URL, SPACEBASIC_LOGIN_URL

EDGE_PATHS = [
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    Path(r"C:\Program Files\Edge\Application\msedge.exe"),
]
CHROME_PATHS = [
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
]

BLOCKED_THIRD_PARTY_DOMAINS = (
    "razorpay.com",
    "easebuzz.in",
    "google-analytics.com",
    "googletagmanager.com",
    "clarity.ms",
)

OTP_SESSION_TTL_SECONDS = 240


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
    elif "egg" in low:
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

        chosen: MealRow | None = None
        for target_diet in prefs.diet_priority:
            chosen = next((r for r in candidates if r.diet == target_diet), None)
            if chosen is not None:
                break

        if chosen is None and not (prefs.only_if_non_veg_or_egg and cat in ("lunch", "dinner")):
            chosen = candidates[0]

        if chosen is not None:
            plan[cat] = {"action": "book", "row": chosen}
        else:
            plan[cat] = {"action": "skipped_no_match", "row": None}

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
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    upper_method = method.upper()
    rtype = resource_type.lower()

    if parsed.scheme not in ("https", "http"):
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

    # Strict default-deny for everything else (including arbitrary CDNs, S3 avatars, trackers).
    return False, "blocked_default_deny"


def is_safe_rsvp_payload(post_data: str | None) -> tuple[bool, str]:
    """Validate that a POST /api/v3/messmanager/rsvpmeal body only books 'Coming'."""
    if not post_data:
        return False, "blocked_empty_rsvp_payload"
    try:
        parsed = json.loads(post_data)
    except Exception:
        return False, "blocked_unparseable_rsvp_payload"
    if not isinstance(parsed, dict):
        return False, "blocked_invalid_rsvp_payload"

    serialized_low = json.dumps(parsed).lower()
    if "not coming" in serialized_low or "cancel" in serialized_low or "delete" in serialized_low:
        return False, "blocked_cancel_payload"

    for key in ("coming", "isComing", "is_coming", "status", "rsvpStatus"):
        if key in parsed:
            val = parsed[key]
            if val is False or val == 0 or str(val).strip().lower() in ("0", "false", "not coming"):
                return False, "blocked_negative_rsvp_status"
    return True, "allowed_coming_payload"


class MealOnlyFirewall:
    """Playwright route guard enforcing meal-only scope and recording an audit trail."""

    def __init__(self) -> None:
        self.enabled: bool = False
        self.allowed_api_calls: list[str] = []
        self.mutations_executed: list[str] = []
        self.blocked_requests: list[str] = []

    async def handle_route(self, route: Route) -> None:
        req = route.request
        if not self.enabled:
            await route.continue_()
            return

        allowed, reason = evaluate_meal_only_request(
            req.method, req.url, req.resource_type
        )
        parsed = urlparse(req.url)
        short_target = f"{req.method.upper()} {parsed.hostname}{parsed.path}"

        if not allowed:
            if len(self.blocked_requests) < 50:
                self.blocked_requests.append(f"{short_target} ({reason})")
            await route.abort("blockedbyclient")
            return

        # Extra safety check on rsvpmeal POST body: strictly allow booking Coming.
        if (
            parsed.hostname == "api.spacebasic.com"
            and parsed.path.rstrip("/") == "/api/v3/messmanager/rsvpmeal"
            and req.method.upper() == "POST"
        ):
            safe_body, body_reason = is_safe_rsvp_payload(req.post_data)
            if not safe_body:
                self.blocked_requests.append(f"{short_target} ({body_reason})")
                await route.abort("blockedbyclient")
                return
            self.mutations_executed.append(short_target)
        elif parsed.hostname == "api.spacebasic.com" and req.method.upper() == "GET":
            if short_target not in self.allowed_api_calls:
                self.allowed_api_calls.append(short_target)

        await route.continue_()

    def audit_summary(self) -> dict[str, Any]:
        return {
            "meal_only_enforced": True,
            "allowed_api_calls": self.allowed_api_calls,
            "mutations_executed": self.mutations_executed,
            "blocked_requests_count": len(self.blocked_requests),
            "blocked_sample": self.blocked_requests[:10],
        }


async def _launch_browser(playwright) -> Browser:
    """Launch headless browser using bundled Chromium or system Edge/Chrome on Windows."""
    browser_channel = os.environ.get("PLAYWRIGHT_CHANNEL", "").strip()
    if browser_channel:
        return await playwright.chromium.launch(channel=browser_channel, headless=True)

    try:
        return await playwright.chromium.launch(headless=True)
    except Exception:
        if any(p.exists() for p in EDGE_PATHS):
            return await playwright.chromium.launch(channel="msedge", headless=True)
        if any(p.exists() for p in CHROME_PATHS):
            return await playwright.chromium.launch(channel="chrome", headless=True)
        raise


async def _check_consent_and_submit(page: Page) -> None:
    consent = page.locator("input[type='checkbox']")
    if await consent.count() > 0:
        for idx in range(await consent.count()):
            box = consent.nth(idx)
            if await box.is_visible() and not await box.is_checked():
                await box.check()


async def _wait_for_post_login(page: Page, timeout_steps: int = 30) -> tuple[bool, str]:
    for _ in range(timeout_steps):
        if "/login" not in page.url:
            return True, "Signed in successfully"

        yes_btn = page.get_by_role("button", name=re.compile(r"yes\s*&\s*proceed", re.I))
        if await yes_btn.count() > 0 and await yes_btn.first.is_visible():
            await yes_btn.first.click()

        err_el = page.locator(".alert-danger, .toast-error, .invalid-feedback, .error-message")
        if await err_el.count() > 0:
            txt = (await err_el.first.inner_text()).strip()
            if txt:
                return False, f"SpaceBasic sign-in failed: {txt}"

        await page.wait_for_timeout(500)

    if "/login" in page.url:
        return False, "SpaceBasic sign-in timed out or credentials/OTP were rejected."
    return True, "Signed in successfully"


async def _login_email_password(page: Page, email: str, password: str) -> tuple[bool, str]:
    """Authenticate an isolated Playwright page into SpaceBasic with Email + Password."""
    await page.goto(SPACEBASIC_LOGIN_URL, wait_until="domcontentloaded", timeout=45000)
    await page.wait_for_selector("button.email", timeout=20000)
    await page.locator("button.email").click()

    use_pw = page.get_by_text(re.compile(r"or\s+use\s+password", re.I))
    if await use_pw.count() > 0 and await use_pw.first.is_visible():
        await use_pw.first.click()

    await page.wait_for_selector("input#email", timeout=15000)
    await page.fill("input#email", email)
    await page.fill("input#password", password)
    await _check_consent_and_submit(page)
    await page.locator("button.login-btn").click()
    return await _wait_for_post_login(page)


# Pending interactive OTP login sessions (for Mobile SMS, Mobile WhatsApp, and Email OTP).
@dataclass
class PendingOTPSession:
    playwright: Any
    browser: Browser
    context: BrowserContext
    page: Page
    login_method: str
    identifier: str
    created_at: float


_PENDING_OTP_SESSIONS: dict[str, PendingOTPSession] = {}


async def _cleanup_expired_otp_sessions() -> None:
    now = time.time()
    expired = [
        sid
        for sid, sess in _PENDING_OTP_SESSIONS.items()
        if now - sess.created_at > OTP_SESSION_TTL_SECONDS
    ]
    for sid in expired:
        sess = _PENDING_OTP_SESSIONS.pop(sid, None)
        if sess is not None:
            try:
                await sess.context.close()
                await sess.browser.close()
                await sess.playwright.stop()
            except Exception:
                pass


async def start_otp_login(login_method: str, identifier: str) -> dict[str, Any]:
    """
    Open SpaceBasic login, choose Email OTP or Mobile (SMS / WhatsApp) OTP,
    generate the OTP, and hold the isolated browser session for step 2 verification.
    """
    await _cleanup_expired_otp_sessions()

    pw = await async_playwright().start()
    browser = await _launch_browser(pw)
    context = await browser.new_context(
        viewport={"width": 1280, "height": 900},
        service_workers="block",
        accept_downloads=False,
        permissions=[],
    )
    page = await context.new_page()

    try:
        await page.goto(SPACEBASIC_LOGIN_URL, wait_until="domcontentloaded", timeout=45000)
        await page.wait_for_selector("button.email", timeout=20000)

        if login_method == "email_otp":
            await page.locator("button.email").click()
            otp_link = page.get_by_text(re.compile(r"or\s+use\s+email\s+otp", re.I))
            if await otp_link.count() > 0 and await otp_link.first.is_visible():
                await otp_link.first.click()
            await page.wait_for_selector("input#email", timeout=15000)
            await page.fill("input#email", identifier.strip())
            await _check_consent_and_submit(page)
            await page.get_by_role("button", name=re.compile(r"generate\s+otp", re.I)).click()
        elif login_method in ("mobile_sms", "mobile_whatsapp"):
            await page.locator("button.phone").click()
            await page.wait_for_selector("input#mobile", timeout=15000)
            await page.fill("input#mobile", identifier.strip())

            channel_label = "WhatsApp" if login_method == "mobile_whatsapp" else "SMS"
            channel_btn = page.locator("button.otp-method-btn").filter(
                has_text=re.compile(rf"^\s*{channel_label}\s*$", re.I)
            )
            if await channel_btn.count() > 0:
                await channel_btn.first.click()

            await _check_consent_and_submit(page)
            await page.get_by_role("button", name=re.compile(r"generate\s+otp", re.I)).click()
        else:
            raise ValueError(f"Unsupported OTP login method: {login_method}")

        # Wait for OTP input field or error message.
        otp_ready = False
        error_msg = ""
        for _ in range(24):
            err_el = page.locator(".alert-danger, .toast-error, .invalid-feedback, .error-message")
            if await err_el.count() > 0:
                txt = (await err_el.first.inner_text()).strip()
                if txt:
                    error_msg = txt
                    break

            otp_inputs = page.locator(
                "input[maxlength='1'], input[placeholder*='otp' i], input[name*='otp' i], input[id*='otp' i]"
            )
            if await otp_inputs.count() > 0 and await otp_inputs.first.is_visible():
                otp_ready = True
                break

            verify_btn = page.get_by_role(
                "button", name=re.compile(r"(verify|sign\s*in|submit)", re.I)
            )
            if await verify_btn.count() > 0 and await verify_btn.first.is_visible():
                # Ensure "Generate OTP" is gone or OTP prompt is visible.
                gen_btn = page.get_by_role("button", name=re.compile(r"generate\s+otp", re.I))
                if await gen_btn.count() == 0 or not await gen_btn.first.is_visible():
                    otp_ready = True
                    break

            await page.wait_for_timeout(500)

        if error_msg:
            await context.close()
            await browser.close()
            await pw.stop()
            return {"ok": False, "message": f"SpaceBasic OTP error: {error_msg}"}

        if not otp_ready:
            # Keep session alive anyway in case OTP inputs rendered with non-standard attributes.
            pass

        otp_session_id = secrets.token_urlsafe(24)
        _PENDING_OTP_SESSIONS[otp_session_id] = PendingOTPSession(
            playwright=pw,
            browser=browser,
            context=context,
            page=page,
            login_method=login_method,
            identifier=identifier.strip(),
            created_at=time.time(),
        )
        return {
            "ok": True,
            "otp_session_id": otp_session_id,
            "message": "OTP sent by SpaceBasic. Enter the code you received to connect your account.",
        }
    except Exception as exc:
        try:
            await context.close()
            await browser.close()
            await pw.stop()
        except Exception:
            pass
        return {"ok": False, "message": f"Could not trigger SpaceBasic OTP: {exc}"}


async def complete_otp_login(otp_session_id: str, otp_code: str) -> dict[str, Any]:
    """Submit OTP into the waiting SpaceBasic page and capture encrypted-ready storage_state."""
    await _cleanup_expired_otp_sessions()
    sess = _PENDING_OTP_SESSIONS.pop(otp_session_id, None)
    if sess is None:
        return {
            "ok": False,
            "message": "OTP session expired or not found. Please request a new OTP.",
        }

    clean_otp = "".join(ch for ch in otp_code.strip() if ch.isdigit())
    if not clean_otp:
        await sess.context.close()
        await sess.browser.close()
        await sess.playwright.stop()
        return {"ok": False, "message": "Please enter the numeric OTP code."}

    page = sess.page
    try:
        # Case 1: Split single-digit OTP boxes (e.g., 4 or 6 inputs with maxlength=1)
        digit_boxes = page.locator("input[maxlength='1']:visible")
        box_count = await digit_boxes.count()
        if box_count >= 4:
            for idx, digit in enumerate(clean_otp[:box_count]):
                await digit_boxes.nth(idx).fill(digit)
        else:
            # Case 2: Single OTP input field
            otp_input = page.locator(
                "input[placeholder*='otp' i]:visible, input[name*='otp' i]:visible, input[id*='otp' i]:visible, input[type='tel']:visible, input[type='number']:visible"
            )
            if await otp_input.count() > 0:
                await otp_input.first.fill(clean_otp)
            else:
                visible_text = page.locator("input[type='text']:visible")
                if await visible_text.count() > 0:
                    await visible_text.last.fill(clean_otp)
                else:
                    return {"ok": False, "message": "Could not locate the SpaceBasic OTP input field."}

        verify_btn = page.get_by_role(
            "button", name=re.compile(r"(verify|sign\s*in|submit|login)", re.I)
        )
        if await verify_btn.count() > 0 and await verify_btn.first.is_visible():
            await verify_btn.first.click()

        ok, msg = await _wait_for_post_login(page)
        if not ok:
            return {"ok": False, "message": msg}

        storage_state = await sess.context.storage_state()
        return {
            "ok": True,
            "message": "SpaceBasic connected via OTP!",
            "storage_state_json": json.dumps(storage_state),
        }
    except Exception as exc:
        return {"ok": False, "message": f"OTP verification failed: {exc}"}
    finally:
        try:
            await sess.context.close()
            await sess.browser.close()
            await sess.playwright.stop()
        except Exception:
            pass


async def _extract_tab_rows(page: Page) -> list[MealRow]:
    """Parse all meal rows currently rendered in the SpaceBasic Mess Booking table."""
    no_records = page.locator("text=No Records Found")
    if await no_records.count() > 0 and await no_records.first.is_visible():
        return []

    raw_rows = await page.evaluate(
        """() => {
            const trs = [...document.querySelectorAll('table tbody tr')];
            return trs.map((tr, idx) => {
                const tds = [...tr.querySelectorAll('td')];
                const mealName = (tds[0]?.innerText || '').trim();
                const mealDate = (tds[1]?.innerText || '').trim();
                const timings = (tds[2]?.innerText || '').trim();
                const statusText = (tds[3]?.innerText || '').trim();
                const hasQr = !!tr.querySelector('button[title="Mess Booking QR"]');
                const bookBtn = [...tr.querySelectorAll('button')].find(
                    b => (b.innerText || '').trim().toLowerCase() === 'book meal'
                );
                const disabledSpan = tr.querySelector('td span.color-red');
                const disabledReason = disabledSpan && !bookBtn && statusText !== 'Coming'
                    ? (disabledSpan.innerText || '').trim()
                    : '';
                return {
                    row_index: idx,
                    meal_name: mealName,
                    meal_date: mealDate,
                    timings: timings,
                    status_text: statusText,
                    is_booked: statusText.toLowerCase() === 'coming' || hasQr,
                    is_bookable: !!bookBtn,
                    disabled_reason: disabledReason,
                };
            }).filter(r => r.meal_name.length > 0);
        }"""
    )
    return [MealRow(**item) for item in raw_rows]


async def _book_single_row(page: Page, row_index: int) -> tuple[bool, str]:
    """Click Book Meal on a row, confirm 'Coming' in the modal, and verify status update."""
    tr = page.locator("table tbody tr").nth(row_index)
    book_btn = tr.get_by_role("button", name=re.compile(r"book\s*meal", re.I))
    await book_btn.click()

    dialog = page.locator("[role='dialog']")
    await dialog.wait_for(state="visible", timeout=15000)

    coming_btn = dialog.get_by_role("button", name=re.compile(r"^\s*coming\s*$", re.I))
    await coming_btn.click()

    await dialog.wait_for(state="hidden", timeout=15000)

    for _ in range(15):
        status_text = (await tr.locator("td").nth(3).inner_text()).strip().lower()
        qr_count = await tr.locator('button[title="Mess Booking QR"]').count()
        if status_text == "coming" or qr_count > 0:
            return True, "Confirmed (Status: Coming)"
        await page.wait_for_timeout(300)

    return False, "Clicked Coming, but Status: Coming did not appear in time"


async def run_spacebasic_booking(
    *,
    email: str = "",
    password: str = "",
    prefs: BookingPreferences,
    storage_state_json: str = "",
    verify_login_only: bool = False,
) -> dict[str, Any]:
    """
    Restore an encrypted SpaceBasic session (or sign in with Email + Password),
    enforce the Meal-Only Firewall, and book/verify meals strictly on
    /module/messmanager/bookings.
    """
    async with async_playwright() as p:
        browser = await _launch_browser(p)
        ctx_kwargs: dict[str, Any] = {
            "viewport": {"width": 1280, "height": 900},
            "service_workers": "block",
            "accept_downloads": False,
            "permissions": [],
        }
        if storage_state_json:
            try:
                ctx_kwargs["storage_state"] = json.loads(storage_state_json)
            except Exception:
                pass

        context = await browser.new_context(**ctx_kwargs)
        page = await context.new_page()
        firewall = MealOnlyFirewall()
        await page.route("**/*", firewall.handle_route)

        try:
            authenticated = False

            # 1. Try existing persistent session first (works for Email+Password AND OTP logins).
            if storage_state_json:
                firewall.enabled = True
                await page.goto(
                    SPACEBASIC_BOOKING_URL, wait_until="domcontentloaded", timeout=45000
                )
                await page.wait_for_timeout(2000)
                if "/login" not in page.url:
                    authenticated = True

            # 2. Fallback to Email + Password login if session was absent or expired.
            if not authenticated:
                if not (email and password):
                    return {
                        "status": "reauth_required",
                        "message": "Your SpaceBasic OTP session expired. Please reconnect once with a fresh OTP on your dashboard.",
                        "tabs": {},
                        "booked": [],
                        "already_booked": [],
                        "skipped": [],
                        "errors": ["SpaceBasic session expired; OTP reconnection required."],
                        "firewall": firewall.audit_summary(),
                    }

                firewall.enabled = False
                ok, login_msg = await _login_email_password(page, email, password)
                if not ok:
                    return {
                        "status": "auth_failed",
                        "message": login_msg,
                        "tabs": {},
                        "booked": [],
                        "already_booked": [],
                        "skipped": [],
                        "errors": [login_msg],
                        "firewall": firewall.audit_summary(),
                    }

            refreshed_state = json.dumps(await context.storage_state())

            if verify_login_only:
                return {
                    "status": "success",
                    "message": "SpaceBasic credentials verified and persistent session saved.",
                    "storage_state_json": refreshed_state,
                    "tabs": {},
                    "booked": [],
                    "already_booked": [],
                    "skipped": [],
                    "errors": [],
                    "firewall": firewall.audit_summary(),
                }

            # Enforce strict Meal-Only Firewall before opening Mess Bookings.
            firewall.enabled = True
            if "/module/messmanager/bookings" not in page.url:
                await page.goto(
                    SPACEBASIC_BOOKING_URL, wait_until="domcontentloaded", timeout=45000
                )

            await page.wait_for_selector("button:has-text('Today')", timeout=20000)
            await page.wait_for_timeout(1200)

            booked: list[dict[str, str]] = []
            already_booked: list[dict[str, str]] = []
            skipped: list[dict[str, str]] = []
            errors: list[str] = []
            tabs_summary: dict[str, Any] = {}

            tab_patterns = [
                ("Tomorrow", re.compile(r"^\s*tomm?orow\s*$", re.I)),
                ("Today", re.compile(r"^\s*today\s*$", re.I)),
            ]

            for label, pattern in tab_patterns:
                tab_btn = page.get_by_role("button", name=pattern)
                if await tab_btn.count() == 0:
                    continue
                await tab_btn.first.click()
                await page.wait_for_timeout(1200)

                rows = await _extract_tab_rows(page)
                if not rows:
                    tabs_summary[label] = {"state": "no_records", "meals": []}
                    continue

                plan = plan_tab_bookings(rows, prefs)
                tab_meals: list[dict[str, str]] = []

                for cat in ("breakfast", "lunch", "dinner"):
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
                    elif action == "book" and row is not None:
                        success, book_msg = await _book_single_row(page, row.row_index)
                        item = {
                            "tab": label,
                            "category": cat,
                            "meal_name": row.meal_name,
                            "meal_date": row.meal_date,
                            "status": "booked" if success else "error",
                            "detail": book_msg,
                        }
                        if success:
                            booked.append(item)
                        else:
                            errors.append(f"{label} {row.meal_name}: {book_msg}")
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

                tabs_summary[label] = {"state": "inspected", "meals": tab_meals}

            # Refresh saved session state at end of run so cookies/tokens stay warm.
            refreshed_state = json.dumps(await context.storage_state())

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
                summary_parts.append(f"Already confirmed: {len(already_booked)}")
            if not booked and not already_booked:
                summary_parts.append("No open meal slots available right now")
            if errors:
                summary_parts.append(f"Errors: {'; '.join(errors)}")

            return {
                "status": status,
                "message": " | ".join(summary_parts),
                "storage_state_json": refreshed_state,
                "tabs": tabs_summary,
                "booked": booked,
                "already_booked": already_booked,
                "skipped": skipped,
                "errors": errors,
                "firewall": firewall.audit_summary(),
            }
        except Exception as exc:
            msg = f"Unexpected automation error: {exc}"
            return {
                "status": "error",
                "message": msg,
                "tabs": {},
                "booked": [],
                "already_booked": [],
                "skipped": [],
                "errors": [msg],
                "firewall": firewall.audit_summary(),
            }
        finally:
            await context.close()
            await browser.close()
