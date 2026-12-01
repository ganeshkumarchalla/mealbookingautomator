"""Unit and integration tests for SpaceBasic Meal Auto-Booker."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main_mod
from app.main import create_app
from app.scheduler import create_scheduler, get_next_run_times
from app.security import (
    create_session_token,
    decrypt_secret,
    encrypt_secret,
    hash_passphrase,
    verify_passphrase,
    verify_session_token,
)
from app.spacebasic import (
    BookingPreferences,
    MealFirewallAudit,
    MealRow,
    _parse_meals_menu_payload,
    classify_meal_row,
    evaluate_meal_only_request,
    is_safe_rsvp_payload,
    plan_tab_bookings,
)


def test_encryption_and_hashing(monkeypatch: pytest.MonkeyPatch):
    from cryptography.exceptions import InvalidTag

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "a" * 64)
    ct = encrypt_secret("MySecretPass#123", context_aad="pw:student@uni.edu")
    assert ct.startswith("v2:")
    assert ct != "MySecretPass#123"
    assert decrypt_secret(ct, context_aad="pw:student@uni.edu") == "MySecretPass#123"

    # AAD prevents ciphertext transplantation across students or purposes
    with pytest.raises(InvalidTag):
        decrypt_secret(ct, context_aad="pw:other@uni.edu")

    h = hash_passphrase("dash-pass-99")
    assert verify_passphrase("dash-pass-99", h) is True
    assert verify_passphrase("wrong-pass", h) is False

    token = create_session_token(42, "student@uni.edu")
    payload = verify_session_token(token)
    assert payload is not None
    assert payload["sid"] == 42
    assert payload["sub"] == "student@uni.edu"
    assert verify_session_token(token + "tamper") is None


def test_classify_meal_row():
    assert classify_meal_row("Breakfast Veg") == ("breakfast", "veg")
    assert classify_meal_row("Lunch Non Veg") == ("lunch", "non_veg")
    assert classify_meal_row("Lunch Eggetarian") == ("lunch", "eggetarian")
    assert classify_meal_row("Dinner Non-Veg") == ("dinner", "non_veg")
    assert classify_meal_row("Dinner Veg") == ("dinner", "veg")


def test_meal_only_firewall_policy():
    # Allowed mess page & mess APIs
    assert evaluate_meal_only_request(
        "GET", "https://portal.spacebasic.com/module/messmanager/bookings", "document"
    )[0] is True
    assert evaluate_meal_only_request(
        "GET", "https://api.spacebasic.com/api/v3/messmanager/mealsmenu?mealDate=2026-12-02", "xhr"
    )[0] is True
    assert evaluate_meal_only_request(
        "GET", "https://api.spacebasic.com/api/v3/permissions?section=mess", "xhr"
    )[0] is True
    assert evaluate_meal_only_request(
        "POST", "https://api.spacebasic.com/api/v3/messmanager/rsvpmeal", "xhr"
    )[0] is True

    # Blocked non-meal pages, profile reads, fees, payments, logout, and other writes
    assert evaluate_meal_only_request(
        "GET", "https://portal.spacebasic.com/module/fees", "document"
    ) == (False, "blocked_non_meal_navigation")
    assert evaluate_meal_only_request(
        "GET", "https://portal.spacebasic.com/module/profile", "document"
    ) == (False, "blocked_non_meal_navigation")
    assert evaluate_meal_only_request(
        "GET", "https://api.spacebasic.com/api/v3/profile/details?userId=1", "xhr"
    ) == (False, "blocked_non_meal_api_read")
    assert evaluate_meal_only_request(
        "GET", "https://api.spacebasic.com/api/v3/permissions?section=profile", "xhr"
    ) == (False, "blocked_non_mess_permissions")
    assert evaluate_meal_only_request(
        "POST", "https://api.spacebasic.com/api/v3/auth/logout", "xhr"
    ) == (False, "blocked_non_meal_mutation")
    assert evaluate_meal_only_request(
        "POST", "https://api.spacebasic.com/api/v3/fees/pay", "xhr"
    ) == (False, "blocked_non_meal_mutation")
    assert evaluate_meal_only_request(
        "GET", "https://api.razorpay.com/v1/checkout/public", "document"
    ) == (False, "blocked_payment_or_analytics")
    assert evaluate_meal_only_request(
        "GET", "https://api.spacebasic.com/api/v3/messmanager/reports", "xhr"
    ) == (False, "blocked_non_meal_api_read")
    assert evaluate_meal_only_request(
        "POST", "https://portal.spacebasic.com/beacon", "beacon"
    ) == (False, "blocked_exfiltration_channel")
    assert evaluate_meal_only_request(
        "GET", "https://evil.example.com/script.js", "script"
    ) == (False, "blocked_default_deny")

    assert is_safe_rsvp_payload('{"mealId": 42, "coming": true}')[0] is True
    assert is_safe_rsvp_payload('{"mealId": 42, "coming": false}')[0] is False
    assert is_safe_rsvp_payload('{"status": "Not Coming"}')[0] is False
    assert is_safe_rsvp_payload("not-json")[0] is False


def test_plan_tab_bookings_priority_and_existing():
    rows = [
        MealRow(0, "Breakfast Veg", "2026-12-02", "07:00-10:00", "-", False, True),
        MealRow(1, "Lunch Veg", "2026-12-02", "11:00-15:00", "-", False, True),
        MealRow(2, "Lunch Eggetarian", "2026-12-02", "11:00-15:00", "-", False, True),
        MealRow(3, "Lunch Non Veg", "2026-12-02", "11:00-15:00", "-", False, True),
        MealRow(4, "Dinner Veg", "2026-12-02", "19:00-21:30", "Coming", True, False),
        MealRow(5, "Dinner Non Veg", "2026-12-02", "19:00-21:30", "-", False, True),
    ]
    prefs = BookingPreferences()
    plan = plan_tab_bookings(rows, prefs)

    assert plan["breakfast"]["action"] == "book"
    assert plan["breakfast"]["row"].meal_name == "Breakfast Veg"

    assert plan["lunch"]["action"] == "book"
    assert plan["lunch"]["row"].meal_name == "Lunch Non Veg"

    assert plan["dinner"]["action"] == "already_booked"
    assert plan["dinner"]["row"].meal_name == "Dinner Veg"


def test_plan_tab_bookings_only_non_veg_or_egg():
    rows = [
        MealRow(0, "Breakfast Veg", "2026-12-02", "07:00-10:00", "-", False, True),
        MealRow(1, "Lunch Veg", "2026-12-02", "11:00-15:00", "-", False, True),
        MealRow(2, "Dinner Eggetarian", "2026-12-02", "19:00-21:30", "-", False, True),
    ]
    prefs = BookingPreferences(only_if_non_veg_or_egg=True)
    plan = plan_tab_bookings(rows, prefs)

    assert plan["breakfast"]["action"] == "book"
    assert plan["lunch"]["action"] == "skipped_veg_only"
    assert plan["dinner"]["action"] == "book"
    assert plan["dinner"]["row"].meal_name == "Dinner Eggetarian"


def test_api_enroll_login_preferences_and_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "b" * 64)
    db_file = tmp_path / "test.db"
    app = create_app(db_path=db_file, enable_scheduler=True)

    with TestClient(app) as client:
        home = client.get("/")
        assert home.status_code == 200
        assert "Meal-Only Access Guaranteed" in home.text

        health = client.get("/api/health")
        assert health.status_code == 200
        hdata = health.json()
        assert hdata["status"] == "ok"
        assert hdata["guarantee"]["allowed_page"] == "/module/messmanager/bookings"

        bad = client.post(
            "/api/students/enroll",
            json={
                "full_name": "Student One",
                "spacebasic_email": "one@uni.edu",
                "spacebasic_password": "pw1",
                "dashboard_passphrase": "secret-phrase",
                "consent_accepted": False,
                "verify_credentials": False,
            },
        )
        assert bad.status_code == 400

        res = client.post(
            "/api/students/enroll",
            json={
                "full_name": "Student One",
                "university_name": "Demo University",
                "spacebasic_email": "one@uni.edu",
                "spacebasic_password": "pw1",
                "dashboard_passphrase": "secret-phrase",
                "consent_accepted": True,
                "verify_credentials": False,
            },
        )
        assert res.status_code == 201
        student = res.json()["student"]
        assert student["login_method"] == "email_password"
        assert "encrypted_spacebasic_password" not in student
        assert "encrypted_storage_state" not in student
        assert "dashboard_passphrase_hash" not in student

        me = client.get("/api/me")
        assert me.status_code == 200
        assert me.json()["student"]["is_active"] is True

        upd = client.patch(
            "/api/me/preferences",
            json={"is_active": False, "only_if_non_veg_or_egg": True},
        )
        assert upd.status_code == 200
        assert upd.json()["student"]["is_active"] is False
        assert upd.json()["student"]["only_if_non_veg_or_egg"] is True

        client.post("/api/auth/logout")
        assert client.get("/api/me").status_code == 401

        bad_login = client.post(
            "/api/auth/login",
            json={"identifier": "one@uni.edu", "dashboard_passphrase": "wrong"},
        )
        assert bad_login.status_code == 401

        good_login = client.post(
            "/api/auth/login",
            json={"identifier": "one@uni.edu", "dashboard_passphrase": "secret-phrase"},
        )
        assert good_login.status_code == 200

        deleted = client.delete("/api/me")
        assert deleted.status_code == 200
        assert client.get("/api/me").status_code == 401


def test_mobile_otp_enrollment_and_reconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "c" * 64)

    async def fake_start_otp(login_method: str, identifier: str):
        return {
            "ok": True,
            "otp_session_id": "fake-otp-session-123",
            "message": f"OTP sent via {login_method} to {identifier}",
        }

    async def fake_complete_otp(otp_session_id: str, otp_code: str):
        assert otp_session_id == "fake-otp-session-123"
        assert otp_code == "123456"
        return {
            "ok": True,
            "message": "Connected!",
            "storage_state_json": json.dumps({"cookies": [{"name": "sb_tok", "value": "xyz"}], "origins": []}),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    db_file = tmp_path / "otp_test.db"
    app = create_app(db_path=db_file, enable_scheduler=False)

    with TestClient(app) as client:
        s_res = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "mobile_sms", "identifier": "9876543210"},
        )
        assert s_res.status_code == 200
        otp_sid = s_res.json()["otp_session_id"]

        e_res = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": otp_sid,
                "otp_code": "123456",
                "full_name": "Mobile Student",
                "university_name": "Uni Hostel",
                "login_method": "mobile_sms",
                "identifier": "9876543210",
                "dashboard_passphrase": "mobile-passphrase",
                "consent_accepted": True,
            },
        )
        assert e_res.status_code == 201
        student = e_res.json()["student"]
        assert student["login_method"] == "mobile_sms"
        assert student["login_identifier"] == "9876543210"
        assert student["has_saved_session"] is True
        assert student["connection_status"] == "connected"

        # Logout and sign back in using Mobile No
        client.post("/api/auth/logout")
        l_res = client.post(
            "/api/auth/login",
            json={"identifier": "9876543210", "dashboard_passphrase": "mobile-passphrase"},
        )
        assert l_res.status_code == 200

        # Reconnect OTP
        r_res = client.post(
            "/api/me/reconnect-otp",
            json={
                "otp_session_id": otp_sid,
                "otp_code": "123456",
                "login_method": "mobile_whatsapp",
                "identifier": "9876543210",
            },
        )
        assert r_res.status_code == 200
        assert r_res.json()["student"]["login_method"] == "mobile_whatsapp"


def test_scheduler_ist_jobs():
    import asyncio

    async def _check():
        scheduler = create_scheduler()
        scheduler.start()
        times = get_next_run_times(scheduler)
        scheduler.shutdown(wait=False)
        return times

    times = asyncio.run(_check())
    assert "T19:00:00+05:30" in (times["next_booking_ist"] or "")
    assert "T20:00:00+05:30" in (times["next_verify_ist"] or "")


def test_security_headers_csrf_and_rate_limiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "d" * 64)
    app = create_app(db_path=tmp_path / "sec_test.db", enable_scheduler=False)

    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["cross-origin-opener-policy"] == "same-origin"
        assert res.headers["cross-origin-resource-policy"] == "same-origin"
        assert res.headers["x-permitted-cross-domain-policies"] == "none"
        assert res.headers["cache-control"] == "no-store"
        assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
        assert res.json()["database"] in ("sqlite", "sqlite-ephemeral", "postgres")

        # Dotfile & CMS scanner probes blocked by app firewall
        assert client.get("/.env").status_code == 403
        assert client.get("/.git/config").status_code == 403
        assert client.get("/wp-admin").status_code == 403

        # Oversized payload rejected
        big = client.post(
            "/api/auth/login",
            headers={"Content-Length": "100000"},
            content=b"x" * 100000,
        )
        assert big.status_code == 413

        # Cross-origin POST blocked
        csrf = client.post(
            "/api/auth/login",
            headers={"Origin": "https://attacker.example", "Host": "127.0.0.1:8000"},
            json={"identifier": "x@y.com", "dashboard_passphrase": "wrong"},
        )
        assert csrf.status_code == 403

        # Sliding rate limit triggers 429 after 12 failed login attempts
        for _ in range(12):
            r = client.post(
                "/api/auth/login",
                json={"identifier": "x@y.com", "dashboard_passphrase": "wrong"},
            )
            assert r.status_code == 401
        blocked = client.post(
            "/api/auth/login",
            json={"identifier": "x@y.com", "dashboard_passphrase": "wrong"},
        )
        assert blocked.status_code == 429


def test_vercel_entrypoint_cron_and_mealsmenu_parser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.main import app as vercel_app

    assert vercel_app is not None
    # Verify non-lifespan ASGI invocation works (as on Vercel serverless)
    raw_client = TestClient(vercel_app)
    assert raw_client.get("/").status_code == 200
    assert raw_client.get("/api/health").status_code == 200

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "e" * 64)
    monkeypatch.setenv("CRON_SECRET", "super-cron-secret")

    # Verify SpaceBasic mealsmenu parser + MealFirewallAudit
    is_dis, _, rows = _parse_meals_menu_payload(
        {
            "result": {
                "isDisabled": 0,
                "mealDate": "2026-12-02",
                "meals": [
                    {"mealId": 101, "mealName": "Breakfast Veg", "mealTiming": "07:00-10:00", "status": 1},
                    {"mealId": 102, "mealName": "Lunch Non Veg", "mealTiming": "11:00-15:00", "status": 0},
                ],
            }
        },
        "2026-12-02",
    )
    assert is_dis is False
    assert rows[0].is_booked is True
    assert rows[1].is_bookable is True
    assert rows[1].meal_id == 102

    fw = MealFirewallAudit()
    with pytest.raises(RuntimeError):
        fw.assert_allowed("GET", "https://api.spacebasic.com/api/v3/profile/details")
    with pytest.raises(RuntimeError):
        fw.assert_allowed("POST", "https://api.spacebasic.com/api/v3/messmanager/rsvpmeal", {"status": "0"})

    app = create_app(db_path=tmp_path / "cron_test.db", enable_scheduler=False)
    with TestClient(app) as client:
        assert client.get("/api/cron/book").status_code == 401
        ok = client.get("/api/cron/book", headers={"Authorization": "Bearer super-cron-secret"})
        assert ok.status_code == 200
        assert ok.json()["trigger"] == "scheduled_book"
        ok_v = client.get("/api/cron/verify", headers={"Authorization": "Bearer super-cron-secret"})
        assert ok_v.status_code == 200
        assert ok_v.json()["trigger"] == "scheduled_verify"


def test_non_veg_fallback_to_veg_planning_and_runtime(monkeypatch: pytest.MonkeyPatch):
    import asyncio
    import json
    import httpx
    from app.spacebasic import run_spacebasic_booking

    # 1. When Non-Veg is absent from the menu, Veg must be booked
    rows_veg_only = [
        MealRow(0, "Breakfast Veg", "2026-12-02", "07:00-10:00", "-", False, True, meal_id=1),
        MealRow(1, "Lunch Veg", "2026-12-02", "11:00-15:00", "-", False, True, meal_id=2),
        MealRow(2, "Dinner Veg", "2026-12-02", "19:00-21:30", "-", False, True, meal_id=3),
    ]
    plan = plan_tab_bookings(rows_veg_only, BookingPreferences())
    assert plan["lunch"]["action"] == "book"
    assert plan["lunch"]["row"].meal_name == "Lunch Veg"
    assert plan["dinner"]["action"] == "book"
    assert plan["dinner"]["row"].meal_name == "Dinner Veg"

    # 2. Runtime fallback: if Non-Veg rsvpmeal fails (e.g., quota full), automatically book Veg
    posted_meal_ids: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v3/messmanager/mealsmenu":
            return httpx.Response(
                200,
                json={
                    "result": {
                        "isDisabled": 0,
                        "meals": [
                            {"mealId": 201, "mealName": "Lunch Non Veg", "mealTiming": "11:00-15:00", "status": 0},
                            {"mealId": 202, "mealName": "Lunch Veg", "mealTiming": "11:00-15:00", "status": 0},
                        ],
                    }
                },
            )
        if request.url.path == "/api/v3/messmanager/rsvpmeal":
            body = json.loads(request.content)
            posted_meal_ids.append(body["mealId"])
            if body["mealId"] == 201:
                return httpx.Response(200, json={"statusCode": "F", "result": "Non-Veg quota full"})
            return httpx.Response(200, json={"statusCode": "S", "status": "Meal Booked Successfully"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    orig_async_client = httpx.AsyncClient

    def mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        return orig_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", mock_client)

    # Create a non-expired dummy JWT payload
    import base64
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(b'{"exp":4102444800}').decode().rstrip("=")
    fake_session = json.dumps({
        "jwt": f"{hdr}.{pld}.sig",
        "accessToken": "a",
        "refreshToken": "r",
        "session_id": "s",
        "user_id": "10",
        "tenant_id": "20",
    })

    res = asyncio.run(
        run_spacebasic_booking(
            prefs=BookingPreferences(book_breakfast=False, book_lunch=True, book_dinner=False),
            storage_state_json=fake_session,
        )
    )
    assert res["status"] == "success"
    assert posted_meal_ids[:2] == [201, 202]
    assert any(b["meal_name"] == "Lunch Veg" for b in res["booked"])
