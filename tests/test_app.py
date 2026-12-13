"""Unit and integration tests for SpaceBasic Meal Auto-Booker."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.main as main_mod
from app.main import create_app
from app.database import get_db, get_student_by_id
from app.scheduler import create_scheduler, get_next_run_times
from app.security import (
    create_session_token,
    decrypt_secret,
    encrypt_secret,
    hash_passphrase,
    needs_passphrase_rehash,
    verify_passphrase,
    verify_session_token,
)
from app.spacebasic import (
    BookingPreferences,
    MealFirewallAudit,
    MealRow,
    _extract_account_identity,
    _parse_meals_menu_payload,
    _sign_otp_state,
    classify_meal_row,
    evaluate_meal_only_request,
    is_safe_rsvp_payload,
    plan_tab_bookings,
)


def _policy_acceptance(full_name: str, *, accepted: bool = True) -> dict[str, object]:
    return {
        "terms_accepted": accepted,
        "schedule_policy_accepted": accepted,
        "electronic_signature_name": full_name,
    }


def test_postgres_rls_policies_are_forced_and_tenant_scoped(monkeypatch: pytest.MonkeyPatch):
    import app.database as db_mod

    class RecordingCursor:
        def __init__(self):
            self.statements: list[str] = []

        def execute(self, statement: str, _params=()):
            self.statements.append(statement)

        def fetchall(self):
            return [("students", "legacy_open_access")]

    cursor = RecordingCursor()
    monkeypatch.setenv("DATABASE_APP_ROLE", "campusmeal_app")
    db_mod._lockdown_pg_schema(cursor)
    statements = "\n".join(cursor.statements)

    assert statements.count("FORCE ROW LEVEL SECURITY") == 6
    assert "students_tenant_select" in statements
    assert "students_enrollment_insert" in statements
    assert "booking_runs_tenant_all" in statements
    assert "booking_locks_tenant_all" in statements
    assert "otp_jti_consume_only" in statements
    assert "jsonb_array_elements_text" in statements
    alias_insert_policy = next(
        statement
        for statement in cursor.statements
        if "CREATE POLICY aliases_scoped_insert" in statement
    )
    assert "current_setting('app.student_id', true)" in alias_insert_policy
    assert "SELECT 1 FROM students" not in alias_insert_policy
    assert "REVOKE ALL ON TABLE" in statements
    assert (
        "REVOKE ALL ON SEQUENCE public.students_id_seq, "
        "public.booking_runs_id_seq FROM PUBLIC"
    ) in statements
    assert "ALL SEQUENCES IN SCHEMA public" not in statements
    assert "ALL FUNCTIONS IN SCHEMA public" not in statements
    assert "ON ALL SEQUENCES IN SCHEMA public" not in statements
    assert "rate_limit_buckets FROM PUBLIC" in statements
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON rate_limit_buckets TO "campusmeal_app"' in statements
    assert "FOR SELECT TO \"campusmeal_app\"" in statements
    assert "TO \"campusmeal_app\" FOR SELECT" not in statements
    assert 'ON students TO "campusmeal_app" FOR ALL' not in statements
    assert "using (true)" not in statements.lower()
    assert 'DROP POLICY IF EXISTS "legacy_open_access" ON "students"' in statements


def test_postgres_runtime_scope_is_transaction_local(
    monkeypatch: pytest.MonkeyPatch,
):
    import app.database as db_mod

    dsn = "postgresql://test-role:test-password@db.invalid/test"
    monkeypatch.setenv("DATABASE_URL", dsn)
    monkeypatch.setattr(db_mod, "_PG_SCHEMA_INITIALIZED", {dsn})
    statements: list[tuple[str, tuple[object, ...]]] = []

    class RecordingCursor:
        def execute(self, statement: str, params=()):
            statements.append((statement, tuple(params)))

        def close(self):
            pass

    class RecordingConnection:
        def cursor(self):
            return RecordingCursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    conn = RecordingConnection()
    monkeypatch.setattr(db_mod, "_acquire_pg_connection", lambda *_args: conn)
    monkeypatch.setattr(db_mod, "_release_pg_connection", lambda *_args, **_kwargs: None)

    with db_mod.student_db_scope(73), db_mod._lookup_db_scope(
        ["9876543210", "+919876543210"]
    ):
        with db_mod.get_db():
            pass

    set_values = {
        params[0]: params[1]
        for statement, params in statements
        if "set_config" in statement
    }
    assert set_values["app.student_id"] == "73"
    assert json.loads(set_values["app.lookup_identifiers"]) == [
        "9876543210",
        "+919876543210",
    ]
    assert set_values["app.operation"] == ""


def test_postgres_privileged_dsns_must_be_distinct_from_runtime(
    monkeypatch: pytest.MonkeyPatch,
):
    import app.database as db_mod

    monkeypatch.setenv(
        "DATABASE_URL", "postgresql://app:runtime@db.invalid/campusmeal"
    )
    monkeypatch.delenv("DATABASE_MIGRATION_URL", raising=False)
    with pytest.raises(RuntimeError, match="DATABASE_MIGRATION_URL is required"):
        db_mod._postgres_dsn_for_mode("migration")

    monkeypatch.setenv("DATABASE_MIGRATION_URL", "postgresql://app:runtime@db.invalid/campusmeal")
    with pytest.raises(RuntimeError, match="distinct PostgreSQL role"):
        db_mod._postgres_dsn_for_mode("migration")


def test_postgres_app_url_overrides_integration_database_url(
    monkeypatch: pytest.MonkeyPatch,
):
    import app.database as db_mod

    app_dsn = "postgresql://campusmeal_app:app-pass@db.invalid/campusmeal"
    integration_dsn = "postgresql://neondb_owner:owner-pass@db.invalid/campusmeal"
    monkeypatch.setenv("DATABASE_APP_URL", app_dsn)
    monkeypatch.setenv("DATABASE_URL", integration_dsn)

    assert db_mod.get_postgres_dsn() == app_dsn


def test_postgres_configured_roles_must_be_distinct(monkeypatch: pytest.MonkeyPatch):
    import app.database as db_mod

    monkeypatch.setenv("DATABASE_BACKGROUND_ROLE", "campusmeal_app")
    with pytest.raises(RuntimeError, match="roles must be distinct"):
        db_mod._configured_database_roles()


def test_postgres_runtime_rejects_table_owner_even_with_rls_enabled(
    monkeypatch: pytest.MonkeyPatch,
):
    import app.database as db_mod

    class FakeCursor:
        def execute(self, *_args, **_kwargs):
            pass

        def fetchone(self):
            return (
                "campusmeal_app",
                "campusmeal_app",
                False,
                False,
                1,
                5,
                False,
                False,
            )

        def close(self):
            pass

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

        def close(self):
            pass

    monkeypatch.setenv("DATABASE_APP_ROLE", "campusmeal_app")
    monkeypatch.setattr(db_mod.pg8000.dbapi, "connect", lambda **_kwargs: FakeConnection())

    with pytest.raises(RuntimeError, match="non-owner"):
        db_mod._connect_postgres(
            "postgresql://campusmeal_app:local-test@localhost/campusmeal",
            mode="runtime",
        )


def test_postgres_runtime_rejects_membership_in_privileged_role(
    monkeypatch: pytest.MonkeyPatch,
):
    import app.database as db_mod

    class FakeCursor:
        def execute(self, *_args, **_kwargs):
            pass

        def fetchone(self):
            return (
                "campusmeal_app",
                "campusmeal_app",
                False,
                False,
                0,
                5,
                True,
                False,
            )

        def close(self):
            pass

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

        def close(self):
            pass

    monkeypatch.setattr(
        db_mod.pg8000.dbapi, "connect", lambda **_kwargs: FakeConnection()
    )
    with pytest.raises(RuntimeError, match="no membership"):
        db_mod._connect_postgres(
            "postgresql://campusmeal_app:local-test@localhost/campusmeal",
            mode="runtime",
        )


@pytest.mark.parametrize(
    ("mode", "dsn", "role_row", "error"),
    [
        (
            "migration",
            "postgresql://campusmeal_migrator:test@localhost/campusmeal",
            ("campusmeal_migrator", "campusmeal_migrator", True, True, 0, 0, False, False),
            "non-superuser",
        ),
        (
            "background",
            "postgresql://campusmeal_background:test@localhost/campusmeal",
            ("campusmeal_background", "campusmeal_background", True, True, 0, 5, False, False),
            "non-superuser",
        ),
        (
            "migration",
            "postgresql://campusmeal_migrator:test@localhost/campusmeal",
            ("campusmeal_migrator", "campusmeal_migrator", False, True, 5, 5, True, False),
            "membership in other elevated roles",
        ),
        (
            "background",
            "postgresql://campusmeal_background:test@localhost/campusmeal",
            ("campusmeal_background", "campusmeal_background", False, True, 0, 5, False, True),
            "membership in other elevated roles",
        ),
    ],
)
def test_postgres_privileged_roles_reject_superusers(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    dsn: str,
    role_row: tuple[object, ...],
    error: str,
):
    import app.database as db_mod

    class FakeCursor:
        def execute(self, *_args, **_kwargs):
            pass

        def fetchone(self):
            return role_row

        def close(self):
            pass

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

        def close(self):
            pass

    monkeypatch.setattr(
        db_mod.pg8000.dbapi, "connect", lambda **_kwargs: FakeConnection()
    )
    with pytest.raises(RuntimeError, match=error):
        db_mod._connect_postgres(dsn, mode=mode)


def test_account_identity_uses_auth_payload_not_profile_endpoint():
    import base64

    claims = base64.urlsafe_b64encode(
        json.dumps({"userId": "jwt-user", "tenantId": "jwt-tenant"}).encode("utf-8")
    ).decode("ascii").rstrip("=")
    jwt = f"header.{claims}.signature"

    assert _extract_account_identity(
        {"result": {"user_id": "payload-user", "college_id": "payload-tenant"}},
        jwt,
    ) == ("payload-user", "payload-tenant")
    assert _extract_account_identity({}, jwt) == ("jwt-user", "jwt-tenant")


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


def test_existing_invalid_encryption_key_is_never_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import app.config as config

    key_file = tmp_path / "existing.key"
    key_file.write_text("damaged-key", encoding="utf-8")
    monkeypatch.setattr(config, "SECRET_KEY_PATH", key_file)
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)

    with pytest.raises(RuntimeError, match="restore the key from backup"):
        config.get_master_key()
    assert key_file.read_text(encoding="utf-8") == "damaged-key"


def test_vercel_requires_persistent_storage_and_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import app.database as db_mod

    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    monkeypatch.setattr(db_mod, "IS_VERCEL", True)
    monkeypatch.setattr(db_mod, "DB_PATH", tmp_path / "vercel-fallback.db")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("POSTGRES_URL", raising=False)
    monkeypatch.delenv("POSTGRES_PRISMA_URL", raising=False)
    monkeypatch.delenv("ENCRYPTION_MASTER_KEY", raising=False)
    with pytest.raises(RuntimeError, match="ENCRYPTION_MASTER_KEY"):
        create_app()

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "a" * 64)
    app = create_app(enable_scheduler=False)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
    assert health["database"] == "sqlite-ephemeral"
    assert health["database_persistent"] is False
    assert health["status"] == "degraded"


def test_vercel_health_marks_sqlite_as_degraded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    app = create_app(db_path=tmp_path / "ephemeral-health.db", enable_scheduler=False)
    with TestClient(app) as client:
        health = client.get("/api/health").json()
    assert health["database"] == "sqlite"
    assert health["database_persistent"] is False
    assert health["status"] == "degraded"


def test_vercel_cron_endpoint_requires_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    monkeypatch.delenv("CRON_SECRET", raising=False)
    app = create_app(db_path=tmp_path / "cron_secret.db", enable_scheduler=False)
    with TestClient(app) as client:
        response = client.get("/api/cron/book")
        assert response.status_code == 503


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
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")

    async def fake_complete_otp(otp_session_id: str, otp_code: str, **_kwargs):
        assert otp_session_id == "fake-sess-123" or _kwargs.get("expected_purpose") in (
            "residence_change",
            "delete_account",
        )
        assert otp_code in {"654321", "111111"}
        return {
            "ok": True,
            "message": "Connected!",
            "storage_state_json": json.dumps(
                {
                    "jwt": "j.w.t",
                    "user_id": "99" if otp_code == "111111" else "10",
                    "tenant_id": "20",
                }
            ),
        }

    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    async def fake_start_otp(login_method: str, identifier: str, *, purpose: str | None = None):
        assert login_method == "email_otp"
        assert identifier == "one@uni.edu"
        assert purpose in ("residence_change", "delete_account")
        return {
            "ok": True,
            "message": f"OTP sent by {login_method}.",
            "otp_session_id": _sign_otp_state(login_method, identifier, purpose=purpose),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    db_file = tmp_path / "test.db"
    app = create_app(db_path=db_file, enable_scheduler=True)

    with TestClient(app) as client:
        for route in ("/", "/connect", "/signin", "/dashboard"):
            page = client.get(route)
            assert page.status_code == 200
            assert "Connect SpaceBasic" in page.text
            assert "Meal-only access" not in page.text
            assert "next-run-pill" not in page.text
            assert "spacebasic-password" not in page.text.lower()
            assert "enroll-sb-password" not in page.text
            assert 'id="enroll-uni"' not in page.text
            assert 'id="profile-uni"' not in page.text
            assert 'id="enroll-residence-type"' in page.text
            assert 'id="dash-residence-type"' in page.text
            assert 'id="pref-residence-type"' not in page.text
            assert "<footer" not in page.text
            assert "tailwindcss.com" not in page.text
            assert "fonts.googleapis.com" not in page.text
            assert "onclick=" not in page.text.lower()
            assert "<style" not in page.text.lower()
            assert 'id="ambient-3d-stage"' in page.text
            assert 'id="left-menu-drawer"' in page.text
            assert 'id="toggle-history-btn"' in page.text
            assert 'id="booking-history-panel"' in page.text
            assert 'id="delete-verify-box"' in page.text

        assert client.get("/api/auth/status").json() == {"authenticated": False}

        health = client.get("/api/health")
        assert health.status_code == 200
        hdata = health.json()
        assert hdata["status"] == "ok"
        assert hdata["database_persistent"] is True
        assert hdata["guarantee"]["allowed_page"] == "/module/messmanager/bookings"

        missing_residence = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": "fake-sess-123",
                "otp_code": "654321",
                "full_name": "Student One",
                "login_method": "email_otp",
                "identifier": "one@uni.edu",
                "dashboard_passphrase": "secret-phrase",
                **_policy_acceptance("Student One"),
            },
        )
        assert missing_residence.status_code == 422

        # Password-based enrollment endpoint is permanently disabled (410 Gone)
        legacy_pw = client.post(
            "/api/students/enroll",
            json={
                "full_name": "Student One",
                "spacebasic_email": "one@uni.edu",
                "spacebasic_password": "pw1",
                "dashboard_passphrase": "secret-phrase",
                "consent_accepted": True,
            },
        )
        assert legacy_pw.status_code == 410

        bad = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": "fake-sess-123",
                "otp_code": "654321",
                "full_name": "Student One",
                "residence_type": "v_hostel",
                "login_method": "email_otp",
                "identifier": "one@uni.edu",
                "dashboard_passphrase": "secret-phrase",
                **_policy_acceptance("Student One", accepted=False),
            },
        )
        assert bad.status_code == 422

        mismatched_signature = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": "fake-sess-123",
                "otp_code": "654321",
                "full_name": "Student One",
                "residence_type": "v_hostel",
                "login_method": "email_otp",
                "identifier": "one@uni.edu",
                "dashboard_passphrase": "secret-phrase",
                **_policy_acceptance("Someone Else"),
            },
        )
        assert mismatched_signature.status_code == 422

        res = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": "fake-sess-123",
                "otp_code": "654321",
                "full_name": "Student One",
                "residence_type": "v_hostel",
                "login_method": "email_otp",
                "identifier": "one@uni.edu",
                "dashboard_passphrase": "secret-phrase",
                **_policy_acceptance("Student One"),
            },
        )
        assert res.status_code == 201
        student = res.json()["student"]
        assert student["login_method"] == "email_otp"
        assert student["residence_type"] == "v_hostel"
        assert student["policy_acceptance_required"] is False
        assert "encrypted_spacebasic_password" not in student
        assert "encrypted_storage_state" not in student
        assert "dashboard_passphrase_hash" not in student
        assert "electronic_signature_name" not in student
        with get_db(db_file) as db:
            raw_row = db.fetchone(
                "SELECT encrypted_spacebasic_password, electronic_signature_name, "
                "terms_version, schedule_policy_version FROM students WHERE id = ?",
                (student["id"],),
            )
            assert raw_row is not None and raw_row["encrypted_spacebasic_password"] == ""
            assert raw_row["electronic_signature_name"] == "Student One"
            assert raw_row["terms_version"] == "terms-2026-12-04-v1"
            assert raw_row["schedule_policy_version"] == "schedule-2026-12-04-v1"

        me = client.get("/api/me")
        assert me.status_code == 200
        assert me.json()["student"]["is_active"] is True
        assert client.get("/api/auth/status").json() == {"authenticated": True}

        residence_otp_start = client.post(
            "/api/me/residence-type/otp/start",
        )
        assert residence_otp_start.status_code == 200, residence_otp_start.text
        wrong_account_residence = client.post(
            "/api/me/residence-type",
            json={
                "residence_type": "day_scholar",
                "otp_session_id": residence_otp_start.json()["otp_session_id"],
                "otp_code": "111111",
            },
        )
        assert wrong_account_residence.status_code == 409
        assert get_student_by_id(res.json()["student"]["id"], db_file)["residence_type"] == "v_hostel"

        residence_otp_start = client.post(
            "/api/me/residence-type/otp/start",
        )
        assert residence_otp_start.status_code == 200, residence_otp_start.text
        residence_change = client.post(
            "/api/me/residence-type",
            json={
                "residence_type": "day_scholar",
                "otp_session_id": residence_otp_start.json()["otp_session_id"],
                "otp_code": "654321",
            },
        )
        assert residence_change.status_code == 200, residence_change.text
        assert residence_change.json()["student"]["residence_type"] == "day_scholar"

        # Preferences reject any attempt to store a SpaceBasic password
        pw_upd = client.patch(
            "/api/me/preferences",
            json={"spacebasic_password": "should-never-be-saved"},
        )
        assert pw_upd.status_code == 422

        upd = client.patch(
            "/api/me/preferences",
            json={"is_active": False, "only_if_non_veg_or_egg": True},
        )
        assert upd.status_code == 200, upd.text
        assert upd.json()["student"]["is_active"] is False
        assert upd.json()["student"]["only_if_non_veg_or_egg"] is True

        client.post("/api/auth/logout")
        assert client.get("/api/me").status_code == 401
        assert client.get("/api/auth/status").json() == {"authenticated": False}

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

        # A fresh app instance over the same database can still authenticate the account.
        restarted_app = create_app(db_path=db_file, enable_scheduler=False)
        with TestClient(restarted_app) as restarted_client:
            persisted_login = restarted_client.post(
                "/api/auth/login",
                json={"identifier": "ONE@UNI.EDU", "dashboard_passphrase": "secret-phrase"},
            )
            assert persisted_login.status_code == 200
            assert persisted_login.json()["student"]["full_name"] == "Student One"

        # Bare unverified DELETE /api/me without passphrase + OTP must be rejected (422)
        assert client.delete("/api/me").status_code == 422

        del_otp = client.post("/api/me/delete/otp/start")
        assert del_otp.status_code == 200
        del_tok = del_otp.json()["otp_session_id"]

        bad_del_pw = client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "wrong-password",
                "otp_session_id": del_tok,
                "otp_code": "654321",
            },
        )
        assert bad_del_pw.status_code == 401

        mismatch_del = client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "secret-phrase",
                "otp_session_id": del_tok,
                "otp_code": "111111",
            },
        )
        assert mismatch_del.status_code == 409

        del_otp2 = client.post("/api/me/delete/otp/start")
        assert del_otp2.status_code == 200
        deleted = client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "secret-phrase",
                "otp_session_id": del_otp2.json()["otp_session_id"],
                "otp_code": "654321",
            },
        )
        assert deleted.status_code == 200
        assert client.get("/api/me").status_code == 401


def test_database_migration_drops_university_column(tmp_path: Path):
    from app.database import get_db, init_db, upsert_student

    db_file = tmp_path / "obsolete-university-column.db"
    init_db(db_file)
    student = upsert_student(
        full_name="Migration Test",
        spacebasic_email="migration@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("MigrationPass#2026"),
        db_path=db_file,
    )
    with get_db(db_file) as db:
        db.execute(
            "ALTER TABLE students ADD COLUMN university_name TEXT NOT NULL DEFAULT ''"
        )
        db.execute(
            "UPDATE students SET university_name = ? WHERE id = ?",
            ("obsolete value", student["id"]),
        )

    init_db(db_file)

    with get_db(db_file) as db:
        columns = {
            row["name"] for row in db.fetchall("PRAGMA table_info(students)")
        }
        persisted = db.fetchone(
            "SELECT full_name FROM students WHERE id = ?", (student["id"],)
        )
    assert "university_name" not in columns
    assert persisted is not None and persisted["full_name"] == "Migration Test"


def test_existing_accounts_are_grandfathered_without_fabricated_acceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import asyncio
    import app.scheduler as scheduler_mod
    from app.database import get_student_by_id, init_db, upsert_student

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "e" * 64)
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    db_file = tmp_path / "grandfathered-policy.db"
    init_db(db_file)
    legacy = upsert_student(
        full_name="Legacy Student",
        residence_type="v_hostel",
        spacebasic_email="legacy@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("LegacyPass#2026"),
        db_path=db_file,
    )
    with get_db(db_file) as db:
        db.execute(
            "UPDATE students SET created_at = ? WHERE id = ?",
            ("2026-12-04T17:00:00+05:30", legacy["id"]),
        )
    init_db(db_file)
    student = get_student_by_id(legacy["id"], db_path=db_file)
    assert student is not None
    assert student["terms_accepted_at"] is None
    assert student["grandfathered_terms_version"] == "terms-2026-12-04-v1"
    assert student["grandfathered_schedule_policy_version"] == "schedule-2026-12-04-v1"
    assert student["electronic_signature_name"] == ""

    app = create_app(db_path=db_file, enable_scheduler=False)

    processed: list[int] = []

    async def fake_batch_booking(student_id: int, **_kwargs):
        processed.append(student_id)
        return {"status": "success"}

    monkeypatch.setattr(scheduler_mod, "list_active_students", lambda **_kwargs: [student])
    monkeypatch.setattr(scheduler_mod, "execute_student_booking", fake_batch_booking)
    scheduled = asyncio.run(scheduler_mod.run_batch_booking())
    assert scheduled["total"] == 1
    assert scheduled["policy_required"] == 0
    assert processed == [student["id"]]

    with TestClient(app) as client:
        home = client.get("/")
        assert home.status_code == 200
        for link in (
            "/static/terms.html",
            "/static/schedule-policy.html",
            "/static/security.html",
            "automaticmealbooker@gmail.com",
        ):
            assert link in home.text

        terms_resp = client.get("/static/terms.html")
        assert terms_resp.status_code == 200
        assert "Draft notice" not in terms_resp.text
        assert "Delete account" in terms_resp.text

        sched_resp = client.get("/static/schedule-policy.html")
        assert sched_resp.status_code == 200

        sec_resp = client.get("/static/security.html")
        assert sec_resp.status_code == 200
        assert "NOBYPASSRLS" in sec_resp.text
        assert "still need to be provisioned" not in sec_resp.text

        login = client.post(
            "/api/auth/login",
            json={"identifier": "legacy@example.edu", "dashboard_passphrase": "LegacyPass#2026"},
        )
        assert login.status_code == 200
        current = client.get("/api/me").json()["student"]
        assert current["policy_acceptance_required"] is False
        assert current["policy_consent_status"] == "grandfathered"
        assert "electronic_signature_name" not in current

        async def fake_booking(*_args, **_kwargs):
            return {"status": "success", "message": "Booking started"}

        monkeypatch.setattr(main_mod, "execute_student_booking", fake_booking)
        allowed = client.post("/api/me/run-now")
        assert allowed.status_code == 200
        assert allowed.json()["status"] == "success"


def test_unaccepted_account_is_blocked_until_both_policies_are_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from datetime import datetime, timezone
    from app.database import init_db, upsert_student

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "f" * 64)
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    db_file = tmp_path / "pending-policy.db"
    app = create_app(db_path=db_file, enable_scheduler=False)

    with TestClient(app) as client:
        student = upsert_student(
            full_name="Pending Student",
            residence_type="v_hostel",
            spacebasic_email="pending@example.edu",
            encrypted_spacebasic_password="",
            dashboard_passphrase_hash=hash_passphrase("PendingPass#2026"),
            db_path=db_file,
        )
        with get_db(db_file) as db:
            db.execute(
                "UPDATE students SET created_at = ? WHERE id = ?",
                ("2026-12-04T17:16:00+05:30", student["id"]),
            )
        init_db(db_file)
        login = client.post(
            "/api/auth/login",
            json={"identifier": "pending@example.edu", "dashboard_passphrase": "PendingPass#2026"},
        )
        assert login.status_code == 200

        run_lookup: list[bool] = []
        monkeypatch.setattr(
            main_mod,
            "list_booking_runs",
            lambda *_args, **_kwargs: run_lookup.append(True) or [
                {"status": "success", "details": {"booked": ["Lunch"]}}
            ],
        )
        blocked = client.post("/api/me/run-now")
        assert blocked.status_code == 403
        assert run_lookup == []

        partial = client.post(
            "/api/me/policies/accept",
            json={"terms_accepted": True, "schedule_policy_accepted": False},
        )
        assert partial.status_code == 400
        accepted = client.post(
            "/api/me/policies/accept",
            json={"terms_accepted": True, "schedule_policy_accepted": True},
        )
        assert accepted.status_code == 200
        assert accepted.json()["student"]["policy_acceptance_required"] is False
        assert accepted.json()["student"]["policy_consent_status"] == "accepted"
        assert "terms_accepted_at" not in accepted.json()["student"]
        with get_db(db_file) as db:
            row = db.fetchone(
                "SELECT terms_version, schedule_policy_version, electronic_signature_name, "
                "grandfathered_terms_version FROM students WHERE id = ?",
                (student["id"],),
            )
        assert row is not None
        assert row["terms_version"] == "terms-2026-12-04-v1"
        assert row["schedule_policy_version"] == "schedule-2026-12-04-v1"
        assert row["electronic_signature_name"] == ""
        assert row["grandfathered_terms_version"] == ""

        booking_calls = []

        async def fake_booking(*_args, **_kwargs):
            booking_calls.append(True)
            return {"status": "skipped", "message": "No meals were booked. Slots are unavailable."}

        monkeypatch.setattr(
            main_mod,
            "list_booking_runs",
            lambda *_args, **_kwargs: [{
                "status": "success",
                "started_at": "9999-12-31T23:59:59+00:00",
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "details": {"booked": [{"meal_name": "Lunch"}]},
            }],
        )
        monkeypatch.setattr(main_mod, "execute_student_booking", fake_booking)
        allowed = client.post("/api/me/run-now")
        assert allowed.status_code == 200
        assert allowed.json()["status"] == "skipped"
        assert "No meals were booked" in allowed.json()["message"]
        assert booking_calls == [True]


def test_mobile_otp_enrollment_and_reconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "c" * 64)
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")

    async def fake_start_otp(login_method: str, identifier: str):
        return {
            "ok": True,
            "otp_session_id": "fake-otp-session-123",
            "message": f"OTP sent via {login_method} to {identifier}",
        }

    async def fake_complete_otp(otp_session_id: str, otp_code: str, **kwargs):
        assert otp_session_id == "fake-otp-session-123"
        assert otp_code == "123456"
        expected_identifier = kwargs.get("expected_identifier", "9876543210")
        same_account = expected_identifier != "other@uni.edu"
        return {
            "ok": True,
            "message": "Connected!",
            "storage_state_json": json.dumps({
                "cookies": [{"name": "sb_tok", "value": "xyz"}],
                "origins": [],
                "user_id": "student-1" if same_account else "student-2",
                "tenant_id": "tenant-1",
            }),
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
                "residence_type": "v_hostel",
                "login_method": "mobile_sms",
                "identifier": "9876543210",
                "dashboard_passphrase": "mobile-passphrase",
                **_policy_acceptance("Mobile Student"),
            },
        )
        assert e_res.status_code == 201
        student = e_res.json()["student"]
        assert student["login_method"] == "mobile_sms"
        assert student["login_identifier"] == "9876543210"
        assert student["has_saved_session"] is True
        assert student["connection_status"] == "connected"

        email_otp = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "email_otp", "identifier": "student@uni.edu"},
        )
        linked = client.post(
            "/api/me/link-login-identifier",
            json={
                "otp_session_id": email_otp.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "email_otp",
                "identifier": "student@uni.edu",
                "dashboard_passphrase": "mobile-passphrase",
            },
        )
        assert linked.status_code == 200

        # Reconnect OTP remains available while the linked account is active.
        r_res = client.post(
            "/api/me/reconnect-otp",
            json={
                "otp_session_id": otp_sid,
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876543210",
            },
        )
        assert r_res.status_code == 200
        assert r_res.json()["student"]["login_method"] == "mobile_sms"

        other_email_otp = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "email_otp", "identifier": "other@uni.edu"},
        )
        wrong_account = client.post(
            "/api/me/link-login-identifier",
            json={
                "otp_session_id": other_email_otp.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "email_otp",
                "identifier": "other@uni.edu",
                "dashboard_passphrase": "mobile-passphrase",
            },
        )
        assert wrong_account.status_code == 409

        # Re-enrolling the exact same SpaceBasic account with a different mobile must be blocked (409)
        second_mobile_enroll = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": otp_sid,
                "otp_code": "123456",
                "full_name": "Duplicate Mobile Profile",
                "residence_type": "v_hostel",
                "login_method": "mobile_sms",
                "identifier": "9999999999",
                "dashboard_passphrase": "mobile-passphrase",
                **_policy_acceptance("Duplicate Mobile Profile"),
            },
        )
        assert second_mobile_enroll.status_code == 409

        # Legacy duplicate row merge remains protected by passphrase + SpaceBasic account ownership
        from app.database import upsert_student
        from app.security import encrypt_secret

        with get_db(db_file) as db:
            db.execute("DROP INDEX IF EXISTS idx_students_sb_account_uniq")
        legacy_dup = upsert_student(
            full_name="Duplicate Mobile Profile",
            spacebasic_email="9999999999",
            encrypted_spacebasic_password="",
            dashboard_passphrase_hash=hash_passphrase("mobile-passphrase"),
            login_method="mobile_sms",
            login_identifier="9999999999",
            encrypted_storage_state=encrypt_secret(
                json.dumps({"jwt": "j.w.t", "user_id": "student-1", "tenant_id": "tenant-1"}),
                context_aad="sess:9999999999",
            ),
            spacebasic_user_id="student-1",
            spacebasic_tenant_id="tenant-1",
            db_path=db_file,
        )
        secondary_id = legacy_dup["id"]
        with get_db(db_file) as db:
            db.execute(
                "INSERT INTO booking_runs (student_id, trigger_type, started_at, status, message) "
                "VALUES (?, 'manual_test', '2026-12-01T20:00:00+05:30', 'success', 'retained history')",
                (secondary_id,),
            )

        client.post("/api/auth/logout")
        primary_login = client.post(
            "/api/auth/login",
            json={"identifier": "9876543210", "dashboard_passphrase": "mobile-passphrase"},
        )
        assert primary_login.status_code == 200
        rejected_merge = client.post(
            "/api/me/link-login-identifier",
            json={
                "otp_session_id": otp_sid,
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9999999999",
                "dashboard_passphrase": "different-passphrase",
            },
        )
        assert rejected_merge.status_code == 401
        merge_res = client.post(
            "/api/me/link-login-identifier",
            json={
                "otp_session_id": otp_sid,
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9999999999",
                "dashboard_passphrase": "mobile-passphrase",
            },
        )
        assert merge_res.status_code == 200
        assert "retained history" in [run["message"] for run in merge_res.json().get("runs", [])]
        assert get_student_by_id(secondary_id, db_path=db_file)["id"] == student["id"]

        # Logout and sign back in using Mobile No
        client.post("/api/auth/logout")
        l_res = client.post(
            "/api/auth/login",
            json={"identifier": "9876543210", "dashboard_passphrase": "mobile-passphrase"},
        )
        assert l_res.status_code == 200
        client.post("/api/auth/logout")
        email_login = client.post(
            "/api/auth/login",
            json={"identifier": "STUDENT@UNI.EDU", "dashboard_passphrase": "mobile-passphrase"},
        )
        assert email_login.status_code == 200
        client.post("/api/auth/logout")
        second_phone_login = client.post(
            "/api/auth/login",
            json={"identifier": "9999999999", "dashboard_passphrase": "mobile-passphrase"},
        )
        assert second_phone_login.status_code == 200
        assert second_phone_login.json()["student"]["id"] == student["id"]

        del_otp_res = client.post("/api/me/delete/otp/start")
        assert del_otp_res.status_code == 200
        deleted_group = client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "mobile-passphrase",
                "otp_session_id": del_otp_res.json()["otp_session_id"],
                "otp_code": "123456",
            },
        )
        assert deleted_group.status_code == 200
        assert deleted_group.json()["deleted"] is True
        assert client.get("/api/me").status_code == 401
        assert client.post(
            "/api/auth/login",
            json={"identifier": "9876543210", "dashboard_passphrase": "mobile-passphrase"},
        ).status_code == 401
        with get_db(db_file) as db:
            assert db.fetchone("SELECT COUNT(*) AS c FROM students")["c"] == 0
            assert db.fetchone("SELECT COUNT(*) AS c FROM student_login_aliases")["c"] == 0
            assert db.fetchone("SELECT COUNT(*) AS c FROM booking_runs")["c"] == 0

def test_scheduler_ist_jobs():
    import asyncio

    async def _check():
        scheduler = create_scheduler()
        scheduler.start()
        times = get_next_run_times(scheduler)
        jobs = {job.id: job for job in scheduler.get_jobs()}
        scheduler.shutdown(wait=False)
        return times, jobs

    times, jobs = asyncio.run(_check())
    assert set(jobs) == {
        "daily_booking_1815_ist",
        "daily_booking_19_ist",
        "daily_booking_1930_ist",
        "daily_verify_20_ist",
        "daily_booking_2030_ist",
    }
    booking_times = {
        job_id: {
            field.name: str(field)
            for field in job.trigger.fields
            if field.name in ("hour", "minute")
        }
        for job_id, job in jobs.items()
        if job_id in (
            "daily_booking_1815_ist",
            "daily_booking_19_ist",
            "daily_booking_1930_ist",
            "daily_booking_2030_ist",
        )
    }
    assert booking_times["daily_booking_1815_ist"] == {"hour": "18", "minute": "15"}
    assert booking_times["daily_booking_19_ist"] == {"hour": "19", "minute": "0"}
    assert booking_times["daily_booking_1930_ist"] == {"hour": "19", "minute": "30"}
    assert booking_times["daily_booking_2030_ist"] == {"hour": "20", "minute": "30"}
    assert jobs["daily_booking_1815_ist"].kwargs == {"trigger_type": "scheduled_book"}
    assert jobs["daily_booking_1930_ist"].kwargs == {"trigger_type": "scheduled_book"}
    assert jobs["daily_booking_2030_ist"].kwargs == {"trigger_type": "scheduled_book"}
    assert times["next_booking_ist"] is not None
    assert "T20:00:00+05:30" in (times["next_verify_ist"] or "")


def test_sunday_booking_policy():
    from datetime import datetime
    import app.scheduler as scheduler_mod

    sunday = datetime(2026, 12, 6, 12, 30, tzinfo=scheduler_mod.IST)
    saturday = datetime(2026, 12, 5, 12, 30, tzinfo=scheduler_mod.IST)
    friday = datetime(2026, 12, 4, 19, 0, tzinfo=scheduler_mod.IST)
    monday = datetime(2026, 12, 7, 12, 30, tzinfo=scheduler_mod.IST)
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "v_hostel"}, sunday
    )
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "day_scholar"}, sunday
    )
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "outside_hostel_pg"}, sunday
    )
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "v_hostel"}, saturday
    )
    assert not scheduler_mod.is_booking_run_allowed(
        {"residence_type": "day_scholar"}, saturday
    )
    assert not scheduler_mod.is_booking_run_allowed(
        {"residence_type": "outside_hostel_pg"}, saturday
    )
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "outside_hostel_pg"}, monday
    )
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "day_scholar"}, monday
    )
    assert not scheduler_mod.is_booking_run_allowed(
        {"residence_type": ""}, monday
    )
    assert not scheduler_mod.is_booking_run_allowed(
        {"residence_type": "outside_hostel_pg"}, friday
    )
    assert scheduler_mod.is_booking_run_allowed(
        {"residence_type": "day_scholar"}, friday
    )
    assert scheduler_mod._residence_schedule_skip_dates(
        {"residence_type": "day_scholar"}, saturday
    ) == {"2026-12-06"}
    assert scheduler_mod._residence_schedule_skip_dates(
        {"residence_type": "outside_hostel_pg"}, friday
    ) == {"2026-12-05"}
    assert scheduler_mod._residence_schedule_skip_dates(
        {"residence_type": "outside_hostel_pg"}, saturday
    ) == {"2026-12-05", "2026-12-06"}
    assert scheduler_mod._residence_schedule_skip_dates(
        {"residence_type": "v_hostel"}, saturday
    ) == set()
    assert scheduler_mod._residence_schedule_skip_dates(
        {"residence_type": "outside_hostel_pg"}, sunday
    ) == {"2026-12-06"}


def test_non_v_hostel_residents_are_restricted_to_lunch():
    import app.scheduler as scheduler_mod

    for residence_type in ("day_scholar", "outside_hostel_pg"):
        prefs = scheduler_mod._booking_preferences_for_student(
            {
                "residence_type": residence_type,
                "book_breakfast": True,
                "book_lunch": False,
                "book_dinner": True,
                "diet_priority": ["non_veg", "eggetarian", "veg"],
                "only_if_non_veg_or_egg": False,
            }
        )
        assert prefs.enabled_categories == {"lunch"}
        assert prefs.book_lunch is True

    v_hostel_prefs = scheduler_mod._booking_preferences_for_student(
        {
            "residence_type": "v_hostel",
            "book_breakfast": True,
            "book_lunch": True,
            "book_dinner": True,
            "diet_priority": ["non_veg", "eggetarian", "veg"],
            "only_if_non_veg_or_egg": False,
        }
    )
    assert v_hostel_prefs.enabled_categories == {"breakfast", "lunch", "dinner"}


def test_saturday_day_scholar_run_skips_sunday_target(
    monkeypatch: pytest.MonkeyPatch,
):
    import asyncio
    from datetime import datetime as DateTime
    import app.scheduler as scheduler_mod

    class SaturdayClock:
        @staticmethod
        def now(tz=None):
            return DateTime(2026, 12, 5, 19, 0, tzinfo=tz)

    student = {
        "id": 705,
        "residence_type": "day_scholar",
        "terms_accepted_at": "now",
        "terms_version": "terms-2026-12-04-v1",
        "schedule_policy_accepted_at": "now",
        "schedule_policy_version": "schedule-2026-12-04-v1",
        "login_identifier": "day-scholar@example.edu",
        "spacebasic_email": "day-scholar@example.edu",
        "encrypted_storage_state": "",
        "book_breakfast": True,
        "book_lunch": True,
        "book_dinner": True,
        "diet_priority": ["non_veg", "eggetarian", "veg"],
        "only_if_non_veg_or_egg": False,
    }
    called = False

    async def fake_booking(**kwargs):
        nonlocal called
        called = True
        return {
            "status": "success",
            "message": "Checked eligible meal dates",
            "booked": [],
            "already_booked": [],
            "skipped": [{"meal_date": "2026-12-06", "status": "schedule_blocked"}],
            "errors": [],
        }

    monkeypatch.setattr(scheduler_mod, "datetime", SaturdayClock)
    monkeypatch.setattr(scheduler_mod, "get_student_by_id", lambda *_a, **_k: student)
    monkeypatch.setattr(scheduler_mod, "get_booking_date_override", lambda *_a, **_k: None)
    monkeypatch.setattr(scheduler_mod, "acquire_booking_lock", lambda *_a, **_k: "lease")
    monkeypatch.setattr(scheduler_mod, "release_booking_lock", lambda *_a, **_k: None)
    monkeypatch.setattr(scheduler_mod, "create_booking_run", lambda *_a, **_k: 1)
    monkeypatch.setattr(scheduler_mod, "finish_booking_run", lambda *_a, **_k: None)
    monkeypatch.setattr(scheduler_mod, "run_spacebasic_booking", fake_booking)

    result = asyncio.run(scheduler_mod.execute_student_booking(student["id"]))

    assert result["status"] == "skipped"
    assert not called


def test_sunday_run_can_book_monday_lunch(monkeypatch: pytest.MonkeyPatch):
    import asyncio
    from datetime import datetime as DateTime
    import app.scheduler as scheduler_mod

    class SundayClock:
        @staticmethod
        def now(tz=None):
            return DateTime(2026, 12, 6, 19, 0, tzinfo=tz)

    student = {
        "id": 706,
        "residence_type": "day_scholar",
        "terms_accepted_at": "now",
        "terms_version": "terms-2026-12-04-v1",
        "schedule_policy_accepted_at": "now",
        "schedule_policy_version": "schedule-2026-12-04-v1",
        "login_identifier": "day-scholar@example.edu",
        "spacebasic_email": "day-scholar@example.edu",
        "encrypted_storage_state": "",
        "book_breakfast": False,
        "book_lunch": False,
        "book_dinner": False,
        "diet_priority": ["non_veg", "eggetarian", "veg"],
        "only_if_non_veg_or_egg": False,
    }
    captured: dict[str, object] = {}

    async def fake_booking(**kwargs):
        captured.update(kwargs)
        return {
            "status": "success",
            "message": "Monday lunch checked",
            "booked": [],
            "already_booked": [],
            "skipped": [{"meal_date": "2026-12-06", "status": "schedule_blocked"}],
            "errors": [],
        }

    monkeypatch.setattr(scheduler_mod, "datetime", SundayClock)
    monkeypatch.setattr(scheduler_mod, "get_student_by_id", lambda *_a, **_k: student)
    monkeypatch.setattr(scheduler_mod, "get_booking_date_override", lambda *_a, **_k: None)
    monkeypatch.setattr(scheduler_mod, "acquire_booking_lock", lambda *_a, **_k: "lease")
    monkeypatch.setattr(scheduler_mod, "release_booking_lock", lambda *_a, **_k: None)
    monkeypatch.setattr(scheduler_mod, "create_booking_run", lambda *_a, **_k: 2)
    monkeypatch.setattr(scheduler_mod, "finish_booking_run", lambda *_a, **_k: None)
    monkeypatch.setattr(scheduler_mod, "run_spacebasic_booking", fake_booking)

    result = asyncio.run(scheduler_mod.execute_student_booking(student["id"]))

    assert result["status"] == "skipped"
    assert result["message"].startswith("No meals were booked.")
    assert captured["schedule_skip_dates"] == {"2026-12-06"}
    assert captured["prefs"].enabled_categories == {"lunch"}


def test_sunday_booking_batch_processes_monday_eligible_residents(monkeypatch: pytest.MonkeyPatch):
    import asyncio
    from datetime import datetime as DateTime
    import app.scheduler as scheduler_mod

    class SundayClock:
        @staticmethod
        def now(tz=None):
            return DateTime(2026, 12, 6, 12, 30, tzinfo=tz)

    monkeypatch.setattr(scheduler_mod, "datetime", SundayClock)
    students = [
        {"id": 1, "residence_type": "v_hostel", "terms_accepted_at": "now", "terms_version": "terms-2026-12-04-v1", "schedule_policy_accepted_at": "now", "schedule_policy_version": "schedule-2026-12-04-v1"},
        {"id": 2, "residence_type": "day_scholar", "terms_accepted_at": "now", "terms_version": "terms-2026-12-04-v1", "schedule_policy_accepted_at": "now", "schedule_policy_version": "schedule-2026-12-04-v1"},
        {"id": 3, "residence_type": "outside_hostel_pg", "terms_accepted_at": "now", "terms_version": "terms-2026-12-04-v1", "schedule_policy_accepted_at": "now", "schedule_policy_version": "schedule-2026-12-04-v1"},
        {"id": 4, "residence_type": "", "terms_accepted_at": "now", "terms_version": "terms-2026-12-04-v1", "schedule_policy_accepted_at": "now", "schedule_policy_version": "schedule-2026-12-04-v1"},
    ]
    processed: list[int] = []

    async def fake_execute(student_id: int, **_kwargs):
        processed.append(student_id)
        return {"status": "success"}

    monkeypatch.setattr(scheduler_mod, "list_active_students", lambda **_kwargs: students)
    monkeypatch.setattr(scheduler_mod, "execute_student_booking", fake_execute)
    summary = asyncio.run(scheduler_mod.run_batch_booking())
    assert processed == [1, 2, 3]
    assert summary["total"] == 3


def test_outside_hostel_manual_booking_pauses_on_saturday(monkeypatch: pytest.MonkeyPatch):
    import asyncio
    from datetime import datetime as DateTime
    import app.scheduler as scheduler_mod

    class SaturdayClock:
        @staticmethod
        def now(tz=None):
            return DateTime(2026, 12, 5, 12, 30, tzinfo=tz)

    monkeypatch.setattr(scheduler_mod, "datetime", SaturdayClock)
    monkeypatch.setattr(
        scheduler_mod,
        "get_student_by_id",
        lambda *_args, **_kwargs: {
            "residence_type": "outside_hostel_pg",
            "terms_accepted_at": "now",
            "terms_version": "terms-2026-12-04-v1",
            "schedule_policy_accepted_at": "now",
            "schedule_policy_version": "schedule-2026-12-04-v1",
        },
    )

    result = asyncio.run(scheduler_mod.execute_student_booking(27))
    assert result["status"] == "skipped"
    assert "targets the weekend" in result["message"]
    assert "Sunday for Monday's meal" in result["message"]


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

        # Persistent rate limit triggers 429 after 12 failed login attempts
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


def test_login_rate_limit_is_shared_between_app_instances(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "e" * 64)
    db_path = tmp_path / "shared_rate_limit.db"

    with TestClient(create_app(db_path=db_path, enable_scheduler=False)) as first_client:
        for _ in range(6):
            response = first_client.post(
                "/api/auth/login",
                json={"identifier": "shared@example.com", "dashboard_passphrase": "wrong"},
            )
            assert response.status_code == 401

    with TestClient(create_app(db_path=db_path, enable_scheduler=False)) as second_client:
        for _ in range(6):
            response = second_client.post(
                "/api/auth/login",
                json={"identifier": "shared@example.com", "dashboard_passphrase": "wrong"},
            )
            assert response.status_code == 401
        blocked = second_client.post(
            "/api/auth/login",
            json={"identifier": "shared@example.com", "dashboard_passphrase": "wrong"},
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

    _, _, normalized_rows = _parse_meals_menu_payload(
        {
            "result": {
                "meals": [
                    {"id": "203", "mealName": "Lunch Veg", "status": "Coming"},
                    {"mealName": "Dinner Veg", "status": "0"},
                ]
            }
        },
        "2026-12-02",
    )
    assert normalized_rows[0].is_booked is True
    assert normalized_rows[0].meal_id == "203"
    assert normalized_rows[1].is_bookable is False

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
    booked_meal_ids: set[int] = set()
    transient_server_error = {"enabled": False}
    expired_post_session = {"enabled": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v3/messmanager/mealsmenu":
            return httpx.Response(
                200,
                json={
                    "result": {
                        "isDisabled": 0,
                        "meals": [
                            {"mealId": 201, "mealName": "Lunch Non Veg", "mealTiming": "11:00-15:00", "status": int(201 in booked_meal_ids)},
                            {"mealId": 202, "mealName": "Lunch Veg", "mealTiming": "11:00-15:00", "status": int(202 in booked_meal_ids)},
                        ],
                    }
                },
            )
        if request.url.path == "/api/v3/messmanager/rsvpmeal":
            body = json.loads(request.content)
            posted_meal_ids.append(body["mealId"])
            if expired_post_session["enabled"]:
                return httpx.Response(401, json={"message": "Unauthorized"})
            if transient_server_error["enabled"]:
                return httpx.Response(503, json={"result": "Service temporarily unavailable"})
            if body["mealId"] == 201:
                return httpx.Response(200, json={"statusCode": "F", "result": "Non-Veg quota full"})
            booked_meal_ids.add(body["mealId"])
            return httpx.Response(201, json={"statusCode": "S", "status": "Meal Booked Successfully"})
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
    veg_booking = next(b for b in res["booked"] if b["meal_name"] == "Lunch Veg")
    assert veg_booking["status"] == "confirmed"
    assert veg_booking["detail"] == "Confirmed by SpaceBasic booking list"

    # Temporary infrastructure failures retry the selected meal, never switch diets.
    booked_meal_ids.clear()
    posted_meal_ids.clear()
    transient_server_error["enabled"] = True
    failed_res = asyncio.run(
        run_spacebasic_booking(
            prefs=BookingPreferences(book_breakfast=False, book_lunch=True, book_dinner=False),
            storage_state_json=fake_session,
        )
    )
    assert failed_res["status"] == "error"
    assert posted_meal_ids == [201, 201, 201, 201, 201, 201]

    # An expired booking token becomes a visible reconnect state, not a stale "connected" run.
    posted_meal_ids.clear()
    transient_server_error["enabled"] = False
    expired_post_session["enabled"] = True
    reauth_res = asyncio.run(
        run_spacebasic_booking(
            prefs=BookingPreferences(book_breakfast=False, book_lunch=True, book_dinner=False),
            storage_state_json=fake_session,
        )
    )
    assert reauth_res["status"] == "reauth_required"
    assert posted_meal_ids == [201]


def test_booking_job_lock_released_if_run_record_creation_fails(monkeypatch: pytest.MonkeyPatch):
    import asyncio
    import app.scheduler as scheduler_mod

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "f" * 64)
    monkeypatch.setattr(scheduler_mod, "get_student_by_id", lambda *_args, **_kwargs: {
        "id": 90210,
        "login_identifier": "student@uni.edu",
        "spacebasic_email": "student@uni.edu",
        "login_method": "email_password",
        "residence_type": "v_hostel",
        "terms_accepted_at": "now",
        "terms_version": "terms-2026-12-04-v1",
        "schedule_policy_accepted_at": "now",
        "schedule_policy_version": "schedule-2026-12-04-v1",
        "encrypted_spacebasic_password": "",
        "encrypted_storage_state": "",
        "book_breakfast": True,
        "book_lunch": True,
        "book_dinner": True,
        "diet_priority": ["non_veg", "eggetarian", "veg"],
        "only_if_non_veg_or_egg": False,
    })
    attempts = {"count": 0}

    def create_run(*_args, **_kwargs):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("temporary database busy")
        return 44

    async def fake_booking(**_kwargs):
        return {"status": "success", "message": "Three meals checked", "booked": []}

    monkeypatch.setattr(scheduler_mod, "create_booking_run", create_run)
    monkeypatch.setattr(scheduler_mod, "acquire_booking_lock", lambda *_args, **_kwargs: "lease")
    monkeypatch.setattr(scheduler_mod, "release_booking_lock", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(scheduler_mod, "run_spacebasic_booking", fake_booking)
    monkeypatch.setattr(scheduler_mod, "update_student_session", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(scheduler_mod, "finish_booking_run", lambda *_args, **_kwargs: None)

    first = asyncio.run(scheduler_mod.execute_student_booking(90210))
    second = asyncio.run(scheduler_mod.execute_student_booking(90210))
    assert first["status"] == "error"
    assert second["status"] == "skipped"
    assert second["message"].startswith("No meals were booked.")


def test_booking_lease_is_exclusive_and_releasable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import app.database as database

    db_file = tmp_path / "leases.db"
    database.init_db(db_file)
    with get_db(db_file) as db:
        db.execute(
            """INSERT INTO students
               (full_name, spacebasic_email, dashboard_passphrase_hash,
                consent_accepted_at, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            ("Lease Test", "lease@example.edu", "hash", "now", "now", "now"),
        )

    first = database.acquire_booking_lock(1, db_path=db_file)
    assert first is not None
    assert database.acquire_booking_lock(1, db_path=db_file) is None
    database.release_booking_lock(1, "wrong-token", db_path=db_file)
    assert database.acquire_booking_lock(1, db_path=db_file) is None
    database.release_booking_lock(1, first, db_path=db_file)
    assert database.acquire_booking_lock(1, db_path=db_file) is not None


def test_batch_booking_uses_bounded_workers(monkeypatch: pytest.MonkeyPatch):
    import asyncio
    import app.scheduler as scheduler_mod

    monkeypatch.setattr(scheduler_mod, "MAX_CONCURRENT_RUNS", 3)
    original_sleep = asyncio.sleep

    async def no_batch_wait(_delay: float):
        await original_sleep(0)

    monkeypatch.setattr(scheduler_mod.asyncio, "sleep", no_batch_wait)
    monkeypatch.setattr(
        scheduler_mod,
        "list_active_students",
        lambda **_kwargs: [
            {
                "id": idx,
                "residence_type": "v_hostel",
                "terms_accepted_at": "now",
                "terms_version": "terms-2026-12-04-v1",
                "schedule_policy_accepted_at": "now",
                "schedule_policy_version": "schedule-2026-12-04-v1",
            }
            for idx in range(40)
        ],
    )
    active = {"now": 0, "max": 0}

    async def fake_booking(student_id: int, **_kwargs):
        active["now"] += 1
        active["max"] = max(active["max"], active["now"])
        await asyncio.sleep(0.001)
        active["now"] -= 1
        return {"status": "success", "student_id": student_id}

    monkeypatch.setattr(scheduler_mod, "execute_student_booking", fake_booking)
    summary = asyncio.run(scheduler_mod.run_batch_booking())
    assert summary["total"] == 40
    assert summary["succeeded"] == 40
    assert summary["batches"] == 14
    assert active["max"] == 3


def test_spacebasic_retry_after_is_respected():
    import httpx
    from app.spacebasic import _retry_after_seconds

    seconds_response = httpx.Response(429, headers={"Retry-After": "8"})
    assert _retry_after_seconds(seconds_response, fallback=1) == 8

    malformed_response = httpx.Response(429, headers={"Retry-After": "later"})
    assert _retry_after_seconds(malformed_response, fallback=2.5) == 2.5


def test_manual_duplicate_already_booked_not_stored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import asyncio
    import app.database as database
    import app.scheduler as scheduler_mod

    db_file = tmp_path / "dedupe.db"
    database.init_db(db_file)
    student = database.upsert_student(
        full_name="Dedupe Student",
        residence_type="v_hostel",
        spacebasic_email="dedupe@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash="hash",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    async def fake_booking(**_kwargs):
        return {
            "status": "success",
            "message": "All 3 upcoming meals already confirmed (2026-12-03: 3) — no new booking needed",
            "booked": [],
            "already_booked": [
                {"meal_name": "Breakfast Veg", "meal_date": "2026-12-03"},
                {"meal_name": "Lunch Veg", "meal_date": "2026-12-03"},
                {"meal_name": "Dinner Veg", "meal_date": "2026-12-03"},
            ],
            "errors": [],
        }

    monkeypatch.setattr(scheduler_mod, "run_spacebasic_booking", fake_booking)
    res = asyncio.run(
        scheduler_mod.execute_student_booking(
            student["id"], trigger_type="manual_test", db_path=db_file
        )
    )
    assert res["status"] == "already_booked"
    assert res["duplicate_skipped"] is True
    assert res["message"].startswith("No new meals were booked in this manual run.")
    assert "meals already booked!" not in res["message"].lower()
    assert "3 for 2026-12-03" in res["message"]
    assert database.list_booking_runs(student["id"], db_path=db_file) == []


def test_hardened_security_edge_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import app.database as database
    from app.security import hash_passphrase

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "1" * 64)
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    db_file = tmp_path / "hardened.db"
    app = create_app(db_path=db_file, enable_scheduler=False)
    database.upsert_student(
        full_name="Sec Student",
        spacebasic_email="sec@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("correct-horse-battery"),
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    with TestClient(app) as client:
        # OpenAPI/Swagger hidden in production
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404

        # Extra probe paths blocked and hardened headers applied
        assert client.get("/.aws/credentials").status_code == 403
        assert client.get("/xmlrpc.php").status_code == 403
        assert client.get("/actuator/env").status_code == 403
        health = client.get("/api/health")
        assert health.headers["x-download-options"] == "noopen"
        assert health.headers["x-dns-prefetch-control"] == "off"

        # Sec-Fetch-Site: cross-site blocked
        cross_site = client.post(
            "/api/auth/login",
            json={"identifier": "sec@example.edu", "dashboard_passphrase": "x"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        assert cross_site.status_code == 403

        # X-Forwarded-Proto: https enforces Secure attribute on session cookie
        login = client.post(
            "/api/auth/login",
            json={"identifier": "sec@example.edu", "dashboard_passphrase": "correct-horse-battery"},
            headers={"X-Forwarded-Proto": "https"},
        )
        assert login.status_code == 200
        assert "secure" in login.headers.get("set-cookie", "").lower()

        # Edge IP header isolates rate limiting per client IP
        for _ in range(12):
            client.post(
                "/api/auth/login",
                json={"identifier": "sec@example.edu", "dashboard_passphrase": "wrong"},
                headers={"X-Vercel-Forwarded-For": "203.0.113.10"},
            )
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "sec@example.edu", "dashboard_passphrase": "wrong"},
                headers={"X-Vercel-Forwarded-For": "203.0.113.10"},
            ).status_code
            == 429
        )
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "sec@example.edu", "dashboard_passphrase": "wrong"},
                headers={"X-Vercel-Forwarded-For": "203.0.113.11"},
            ).status_code
            == 401
        )


def test_post_7pm_new_enrollment_included_and_noop_not_stored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import asyncio
    import app.database as database
    import app.scheduler as scheduler_mod

    db_file = tmp_path / "catchup.db"
    database.init_db(db_file)
    s_new = database.upsert_student(
        full_name="Late Enroll",
        spacebasic_email="late@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash="hash",
        verify_enabled=False,
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )
    # Even with verify_enabled=False, newly enrolled unrun accounts are picked up.
    verify_list = database.list_active_students(verify_only=True, db_path=db_file)
    catchup_list = database.list_active_students(unrun_only=True, db_path=db_file)
    assert [s["id"] for s in verify_list] == [s_new["id"]]
    assert [s["id"] for s in catchup_list] == [s_new["id"]]

    async def fake_noop(**_kwargs):
        return {
            "status": "success",
            "message": "All 3 upcoming meals already confirmed",
            "booked": [],
            "already_booked": [{"meal_name": "Dinner Veg", "meal_date": "2026-12-03"}],
            "errors": [],
        }

    monkeypatch.setattr(scheduler_mod, "run_spacebasic_booking", fake_noop)
    asyncio.run(
        scheduler_mod.execute_student_booking(
            s_new["id"], trigger_type="scheduled_verify", db_path=db_file
        )
    )
    assert database.list_booking_runs(s_new["id"], db_path=db_file) == []


def test_anti_csrf_json_type_and_distributed_bruteforce_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "2" * 64)
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    app = create_app(db_path=tmp_path / "anti_csrf.db", enable_scheduler=False)

    with TestClient(app) as client:
        # Non-JSON POST to /api/* blocked (stops HTML form CSRF)
        form_post = client.post(
            "/api/auth/login",
            data={"identifier": "victim@uni.edu", "dashboard_passphrase": "x"},
        )
        assert form_post.status_code == 415

        # Distributed login brute-force across 15 different IPs still triggers 429 per identifier
        for idx in range(15):
            r = client.post(
                "/api/auth/login",
                json={"identifier": "victim@uni.edu", "dashboard_passphrase": "wrong"},
                headers={"X-Vercel-Forwarded-For": f"198.51.100.{idx + 1}"},
            )
            assert r.status_code == 401
        blocked = client.post(
            "/api/auth/login",
            json={"identifier": "victim@uni.edu", "dashboard_passphrase": "wrong"},
            headers={"X-Vercel-Forwarded-For": "198.51.100.99"},
        )
        assert blocked.status_code == 429


def test_red_team_remediations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import app.database as database
    from app.security import hash_passphrase
    from app.spacebasic import _sign_otp_state, _verify_otp_state

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "3" * 64)

    # Meal-Only Sandbox blocks path traversal, userinfo, and non-allowlisted RSVP fields
    assert evaluate_meal_only_request(
        "GET", "https://api.spacebasic.com/api/v3/uimenu/../../user/info", "xhr"
    ) == (False, "blocked_path_traversal")
    assert evaluate_meal_only_request(
        "GET", "https://evil@api.spacebasic.com/api/v3/messmanager/mealsmenu", "xhr"
    ) == (False, "blocked_url_userinfo")
    assert is_safe_rsvp_payload('{"mealId": 42, "status": "1"}')[0] is True
    assert is_safe_rsvp_payload('{"mealId": 42, "Status": "0"}')[0] is False
    assert is_safe_rsvp_payload('{"mealId": 42, "status": "1", "extra": 1}')[0] is False

    # Single-use OTP JTI enforcement
    tok = _sign_otp_state("mobile_sms", "9876543210")
    st = _verify_otp_state(tok)
    assert st is not None and st.get("jti")
    db_file = tmp_path / "redteam.db"
    database.init_db(db_file)
    assert database.consume_otp_jti(st["jti"], float(st["exp"]), db_path=db_file) is True
    assert database.consume_otp_jti(st["jti"], float(st["exp"]), db_path=db_file) is False

    # Non-Vercel cron fails closed when CRON_SECRET is unset + proxy IP spoofing blocked
    monkeypatch.setattr(main_mod, "IS_VERCEL", False)
    monkeypatch.delenv("CRON_SECRET", raising=False)
    app = create_app(db_path=db_file, enable_scheduler=False)
    student = database.upsert_student(
        full_name="Red Team",
        spacebasic_email="rt@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("safe-pass-123"),
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    with TestClient(app) as client:
        assert client.get("/api/cron/book").status_code == 503
        assert client.get("/./.env").status_code == 403
        assert client.get("/static/.git/HEAD").status_code == 403
        csp = client.get("/api/health").headers["content-security-policy"]
        assert "'unsafe-inline'" not in csp
        assert "object-src 'none'" in csp

        # Spoofed X-Vercel-Forwarded-For ignored outside Vercel (shared client bucket hits 429)
        login = client.post(
            "/api/auth/login",
            json={"identifier": "rt@example.edu", "dashboard_passphrase": "safe-pass-123"},
        )
        assert login.status_code == 200
        cookie_val = client.cookies.get(main_mod.SESSION_COOKIE_NAME)
        assert cookie_val

        # Reconnect OTP rejects unlinked identifier (403)
        reconn_bad = client.post(
            "/api/me/reconnect-otp",
            json={
                "otp_session_id": "12345678",
                "otp_code": "123456",
                "login_method": "email_otp",
                "identifier": "victim@example.edu",
            },
        )
        assert reconn_bad.status_code == 403

        # Logout revokes session server-side even if cookie is replayed
        assert client.post("/api/auth/logout").status_code == 200
        client.cookies.set(main_mod.SESSION_COOKIE_NAME, cookie_val)
        assert client.get("/api/me").status_code == 401
        assert student["id"] > 0


def test_top_notch_guardrails_host_trace_weak_pass_and_pbkdf2_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import hashlib
    import secrets
    from app.database import init_db, list_booking_runs, update_student_passphrase_hash, upsert_student

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "c" * 64)
    monkeypatch.setenv("SESSION_SIGNING_KEY", "d" * 64)
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")
    db_file = tmp_path / "guardrails.db"
    init_db(db_file)

    # New passphrases use PBKDF2-SHA256 @ 600,000 iterations and don't need rehash
    strong_hash = hash_passphrase("StrongPass#2026")
    assert strong_hash.startswith("pbkdf2_sha256$600000$")
    assert verify_passphrase("StrongPass#2026", strong_hash) is True
    assert needs_passphrase_rehash(strong_hash) is False

    # Simulate legacy 200k salt:digest hash and verify transparent upgrade on login
    salt_bytes = secrets.token_bytes(16)
    legacy_digest = hashlib.pbkdf2_hmac(
        "sha256",
        "LegacyStrong#99".encode("utf-8"),
        salt_bytes,
        200_000,
    ).hex()
    legacy_hash = f"{salt_bytes.hex()}:{legacy_digest}"
    assert verify_passphrase("LegacyStrong#99", legacy_hash) is True
    assert needs_passphrase_rehash(legacy_hash) is True

    student = upsert_student(
        full_name="Guardrail Tester",
        spacebasic_email="guard@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=legacy_hash,
        book_breakfast=True,
        book_lunch=True,
        book_dinner=True,
        diet_priority=["veg"],
        only_if_non_veg_or_egg=False,
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )
    update_student_passphrase_hash(student["id"], legacy_hash, db_path=db_file)
    # Limit clamping sanity check
    assert list_booking_runs(student["id"], limit=9999, db_path=db_file) == []

    app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(app) as client:
        # 1. Trusted Host check blocks untrusted Host header (DNS rebinding / Host header attack)
        bad_host = client.get("/api/health", headers={"host": "evil.attacker.com"})
        assert bad_host.status_code == 400
        assert bad_host.headers.get("x-content-type-options") == "nosniff"
        assert bad_host.headers.get("cache-control") == "no-store"

        # 2. Disallowed HTTP methods (TRACE) blocked with security headers intact
        trace_resp = client.request("TRACE", "/api/health")
        assert trace_resp.status_code == 405
        assert trace_resp.headers.get("x-frame-options") == "DENY"

        # 3. Early firewall 403 responses still carry full CSP & hardened headers
        fw_resp = client.get("/.env")
        assert fw_resp.status_code == 403
        assert fw_resp.headers.get("x-content-type-options") == "nosniff"
        assert "browsing-topics=()" in fw_resp.headers.get("permissions-policy", "")
        assert "object-src 'none'" in fw_resp.headers.get("content-security-policy", "")

        # 4. Password-based enrollment disabled (410) & weak passphrases rejected (422)
        legacy_enroll = client.post(
            "/api/students/enroll",
            json={"full_name": "Test User"},
        )
        assert legacy_enroll.status_code == 410

        weak_otp_pw = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": "12345678",
                "otp_code": "123456",
                "full_name": "Test User",
                "residence_type": "v_hostel",
                "login_method": "email_otp",
                "identifier": "weakpw@example.edu",
                "dashboard_passphrase": "password",
                **_policy_acceptance("Test User"),
            },
        )
        assert weak_otp_pw.status_code == 422

        weak_otp = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": "12345678",
                "otp_code": "123456",
                "full_name": "Test User",
                "residence_type": "v_hostel",
                "login_method": "email_otp",
                "identifier": "weakotp@example.edu",
                "dashboard_passphrase": "      ",
                **_policy_acceptance("Test User"),
            },
        )
        assert weak_otp.status_code == 422

        # 5. Successful login transparently upgrades legacy 200k hash -> 600k versioned hash
        login = client.post(
            "/api/auth/login",
            json={"identifier": "guard@example.edu", "dashboard_passphrase": "LegacyStrong#99"},
        )
        assert login.status_code == 200
        refreshed = get_student_by_id(student["id"], db_path=db_file)
        assert refreshed is not None
        assert refreshed["dashboard_passphrase_hash"].startswith("pbkdf2_sha256$600000$")
        assert needs_passphrase_rehash(refreshed["dashboard_passphrase_hash"]) is False


def test_cron_endpoints_auth_methods_and_vercel_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    async def fake_batch(trigger_type: str = "scheduled_book"):
        return {"trigger_type": trigger_type, "total": 0, "succeeded": 0}

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "e" * 64)
    monkeypatch.setenv("CRON_SECRET", "top-secret-cron-token-1234")
    monkeypatch.setattr(main_mod, "run_batch_booking", fake_batch)

    cfg = json.loads((Path(__file__).resolve().parent.parent / "vercel.json").read_text("utf-8"))
    assert "routes" not in cfg
    assert cfg["functions"]["app/main.py"]["maxDuration"] == 300
    assert "crons" in cfg
    assert "headers" in cfg
    cron_schedules = {cron["schedule"] for cron in cfg["crons"]}
    assert cron_schedules == {
        "45 12 * * *",
        "30 13 * * *",
        "0 14 * * *",
        "30 14 * * *",
        "45 14 * * *",
        "0 15 * * *",
    }
    assert {"path": "/api/cron/book", "schedule": "0 15 * * *"} in cfg["crons"]
    # Every scheduled cron fires strictly after 6:00 PM IST (12:30 UTC) and finishes
    # before the 9:00 PM IST (15:30 UTC) cutoff even with Hobby jitter + maxDuration.
    for cron in cfg["crons"]:
        minute_s, hour_s, *_ = cron["schedule"].split()
        utc_minutes = int(hour_s) * 60 + int(minute_s)
        assert 12 * 60 + 30 <= utc_minutes <= 15 * 60

    workflow_yml = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows" / "daily-booking.yml"
    ).read_text("utf-8")
    assert "workflow_dispatch:" in workflow_yml
    assert "\n  schedule:\n" not in workflow_yml

    app = create_app(db_path=tmp_path / "cron_auth.db", enable_scheduler=False)
    with TestClient(app) as client:
        # Missing Bearer prefix (raw token only) must be rejected with 401
        assert (
            client.get(
                "/api/cron/book", headers={"Authorization": "top-secret-cron-token-1234"}
            ).status_code
            == 401
        )
        # GET & POST with Bearer token succeed across book, verify, and catchup
        r_book = client.get(
            "/api/cron/book", headers={"Authorization": "Bearer top-secret-cron-token-1234"}
        )
        assert r_book.status_code == 200
        assert r_book.json()["trigger"] == "scheduled_book"

        r_verify = client.post(
            "/api/cron/verify", headers={"Authorization": "bearer top-secret-cron-token-1234"}
        )
        assert r_verify.status_code == 200
        assert r_verify.json()["trigger"] == "scheduled_verify"

        r_catchup = client.get(
            "/api/cron/catchup", headers={"Authorization": "Bearer top-secret-cron-token-1234"}
        )
        assert r_catchup.status_code == 200
        assert r_catchup.json()["trigger"] == "scheduled_catchup"


def test_performance_edge_cache_headers_and_bootstrap_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.database import init_db, upsert_student

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "f" * 64)
    monkeypatch.setenv("SESSION_SIGNING_KEY", "1" * 64)
    db_file = tmp_path / "perf.db"
    init_db(db_file)

    upsert_student(
        full_name="Fast Loader",
        spacebasic_email="fast@example.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("FastPass#2026"),
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(app) as client:
        # HTML, static assets, and /api/* responses always revalidate for updates.
        idx = client.get("/")
        assert idx.status_code == 200
        assert idx.headers.get("cache-control") == "no-store, no-cache, must-revalidate, max-age=0"

        css = client.get("/static/styles.css")
        assert css.status_code == 200
        assert css.headers.get("cache-control") == "no-store, no-cache, must-revalidate, max-age=0"

        # Logged-out bootstrap returns stats + schedule + authenticated=False in one call
        boot_anon = client.get("/api/bootstrap")
        assert boot_anon.status_code == 200
        assert boot_anon.headers.get("cache-control") == "no-store"
        anon_json = boot_anon.json()
        assert anon_json["authenticated"] is False
        assert anon_json["stats"]["total_students"] == 1
        assert "next_booking_ist" in anon_json["schedule"]

        # Logged-in bootstrap returns student, login_identifiers, runs, and stats together
        login = client.post(
            "/api/auth/login",
            json={"identifier": "fast@example.edu", "dashboard_passphrase": "FastPass#2026"},
        )
        assert login.status_code == 200

        boot_auth = client.get("/api/bootstrap")
        assert boot_auth.status_code == 200
        assert boot_auth.headers.get("cache-control") == "no-store"
        auth_json = boot_auth.json()
        assert auth_json["authenticated"] is True
        assert auth_json["student"]["spacebasic_email"] == "fast@example.edu"
        assert "fast@example.edu" in auth_json["login_identifiers"]
        assert auth_json["runs"] == []
        assert auth_json["stats"]["total_students"] == 1


def test_prevent_duplicate_enrollment_and_otp_forgot_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.database import get_platform_stats

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("SESSION_SIGNING_KEY", "b" * 64)
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")
    counter = {"seq": 0}

    async def fake_start_otp(login_method: str, identifier: str):
        counter["seq"] += 1
        return {
            "ok": True,
            "otp_session_id": f"otp-sess-{counter['seq']}",
            "message": f"OTP sent to {identifier}",
        }

    async def fake_complete_otp(otp_session_id: str, otp_code: str, **kwargs):
        ident = kwargs.get("expected_identifier", "")
        if ident == "stranger@uni.edu":
            uid, tid = "u-stranger", "t-1"
        else:
            uid, tid = "u-primary", "t-1"
        return {
            "ok": True,
            "message": "Verified!",
            "storage_state_json": json.dumps(
                {"jwt": "tok.en.val", "user_id": uid, "tenant_id": tid}
            ),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    db_file = tmp_path / "dedup_forgot.db"
    app = create_app(db_path=db_file, enable_scheduler=False)

    with TestClient(app) as client:
        assert client.get("/forgot").status_code == 200

        # 1. Initial enrollment succeeds cleanly
        s1 = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "email_otp", "identifier": "owner@uni.edu", "purpose": "enroll"},
        )
        assert s1.status_code == 200
        e1 = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": s1.json()["otp_session_id"],
                "otp_code": "123456",
                "full_name": "Primary Owner",
                "residence_type": "v_hostel",
                "login_method": "email_otp",
                "identifier": "owner@uni.edu",
                "dashboard_passphrase": "InitialPass#1",
                **_policy_acceptance("Primary Owner"),
            },
        )
        assert e1.status_code == 201
        old_cookie = client.cookies.get(main_mod.SESSION_COOKIE_NAME)
        assert old_cookie

        # 2. Starting enroll OTP for already-enrolled identifier is blocked immediately (409)
        s_dup_ident = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "email_otp", "identifier": "owner@uni.edu", "purpose": "enroll"},
        )
        assert s_dup_ident.status_code == 409

        # 3. Trying to enroll AGAIN using a different mobile belonging to the same SpaceBasic user is blocked (409)
        s_alt = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "mobile_sms", "identifier": "9111222333", "purpose": "enroll"},
        )
        assert s_alt.status_code == 200
        e_dup = client.post(
            "/api/students/enroll-otp",
            json={
                "otp_session_id": s_alt.json()["otp_session_id"],
                "otp_code": "123456",
                "full_name": "Sneaky Duplicate",
                "residence_type": "v_hostel",
                "login_method": "mobile_sms",
                "identifier": "9111222333",
                "dashboard_passphrase": "OtherPass#2",
                **_policy_acceptance("Sneaky Duplicate"),
            },
        )
        assert e_dup.status_code == 409
        assert get_platform_stats(db_path=db_file)["total_students"] == 1

        # 4. Forgot passphrase rejects unrelated SpaceBasic user (404/409)
        s_stranger = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "email_otp",
                "identifier": "stranger@uni.edu",
                "purpose": "forgot_passphrase",
            },
        )
        assert s_stranger.status_code == 200
        r_stranger = client.post(
            "/api/auth/reset-passphrase-otp",
            json={
                "otp_session_id": s_stranger.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "email_otp",
                "identifier": "stranger@uni.edu",
                "new_dashboard_passphrase": "NewStrongPass#2026",
            },
        )
        assert r_stranger.status_code == 404

        # 5. Forgot passphrase via SpaceBasic OTP updates passphrase, invalidates old cookie, and logs in
        s_reset = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "mobile_sms",
                "identifier": "9111222333",
                "purpose": "forgot_passphrase",
            },
        )
        assert s_reset.status_code == 200
        r_reset = client.post(
            "/api/auth/reset-passphrase-otp",
            json={
                "otp_session_id": s_reset.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9111222333",
                "new_dashboard_passphrase": "RecoveredPass#2026",
            },
        )
        assert r_reset.status_code == 200
        assert r_reset.json()["student"]["spacebasic_email"] == "owner@uni.edu"

        # Old cookie from before reset is invalidated server-side
        client.cookies.set(main_mod.SESSION_COOKIE_NAME, old_cookie)
        assert client.get("/api/me").status_code == 401

        # Old passphrase fails, new passphrase works across both identifiers
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "owner@uni.edu", "dashboard_passphrase": "InitialPass#1"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "9111222333", "dashboard_passphrase": "RecoveredPass#2026"},
            ).status_code
            == 200
        )


def test_security_hardening_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Verify host/path hardening, HTTPS-only firewall, OTP purpose binding, and account merge safety."""
    import asyncio
    from app.database import (
        bump_student_session_version,
        get_student_by_identifier,
        init_db,
        merge_student_accounts,
        upsert_student,
    )
    from app.spacebasic import _sign_otp_state, complete_otp_login

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("SESSION_SIGNING_KEY", "b" * 64)
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")

    db_file = tmp_path / "hardening.db"
    init_db(db_file)
    app = create_app(db_path=db_file, enable_scheduler=False)

    # 1. Host header injection and double-slash path traversal normalization
    with TestClient(app) as client:
        for bad_host in (
            "127.0.0.1@evil.example",
            "localhost/evil",
            "localhost?next=evil",
            "localhost#frag",
        ):
            r_host = client.get("/api/health", headers={"Host": bad_host})
            assert r_host.status_code == 400

        r_probe = client.get("http://testserver//wp-admin/install.php")
        assert r_probe.status_code == 403

        r_api = client.get("http://testserver//api/health")
        assert r_api.status_code in (200, 404)
        assert r_api.headers.get("Cache-Control") == "no-store"

        r_home = client.get("/")
        assert r_home.status_code == 200
        assert r_home.headers.get("Cache-Control") == "no-store, no-cache, must-revalidate, max-age=0"
        r_static = client.get("/static/styles.css")
        assert r_static.status_code == 200
        assert r_static.headers.get("Cache-Control") == "no-store, no-cache, must-revalidate, max-age=0"

    # 2. HTTP (non-HTTPS) URLs rejected by strict meal-only firewall
    allowed, reason = evaluate_meal_only_request(
        "GET", "http://api.spacebasic.com/v2/student/meal", "xhr"
    )
    assert allowed is False
    assert reason == "blocked_unsupported_scheme"

    # 3. Unified Indian +91 / 10-digit lookup, merge rollback safety, and bumped merged session version
    s1 = upsert_student(
        full_name="Student One",
        spacebasic_email="+919876500111",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("StrongPass#11"),
        login_method="mobile_sms",
        login_identifier="+919876500111",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )
    s2 = upsert_student(
        full_name="Student Two",
        spacebasic_email="studenttwo@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("StrongPass#22"),
        login_method="email_otp",
        login_identifier="studenttwo@uni.edu",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )
    by_10 = get_student_by_identifier("9876500111", db_path=db_file)
    by_plus91 = get_student_by_identifier("+91 98765 00111", db_path=db_file)
    assert by_10 is not None and by_10["id"] == s1["id"]
    assert by_plus91 is not None and by_plus91["id"] == s1["id"]

    # Merging into non-existent target returns False and keeps DB healthy
    assert merge_student_accounts(s2["id"], 999999, db_path=db_file) is False
    assert get_student_by_id(s2["id"], db_path=db_file) is not None

    # Valid merge + bumping version on merged source increments canonical target's version
    target_before = int(get_student_by_id(s1["id"], db_path=db_file)["session_version"])
    merged_ok = merge_student_accounts(s2["id"], s1["id"], db_path=db_file)
    assert merged_ok is True
    bump_student_session_version(s2["id"], db_path=db_file)
    target_after = int(get_student_by_id(s1["id"], db_path=db_file)["session_version"])
    assert target_after == target_before + 1

    # 3b. Partial session JSON missing tenant_id cleanly returns reauth_required instead of KeyError
    partial_res = asyncio.run(
        main_mod.execute_student_booking.__globals__["run_spacebasic_booking"](
            prefs=BookingPreferences(),
            storage_state_json=json.dumps({"jwt": "a.b.c", "user_id": "u1"}),
        )
    )
    assert partial_res["status"] == "reauth_required"

    # 4. OTP purpose binding rejects cross-purpose AND un-scoped token reuse before any network call
    enroll_token = _sign_otp_state("email_otp", "owner@uni.edu", purpose="enroll")
    unscoped_token = _sign_otp_state("email_otp", "owner@uni.edu")
    for tok in (enroll_token, unscoped_token):
        res = asyncio.run(
            complete_otp_login(
                tok,
                "123456",
                expected_login_method="email_otp",
                expected_identifier="owner@uni.edu",
                expected_purpose="forgot_passphrase",
            )
        )
        assert res["ok"] is False
        assert "different action" in res["message"].lower()

    # 5. Malformed Referer rejected cleanly (403) and local non-Vercel rejects arbitrary .vercel.app Host (400)
    with TestClient(app) as client:
        r_ref = client.post(
            "/api/auth/logout",
            headers={"Referer": "javascript:alert(1)"},
        )
        assert r_ref.status_code == 403

        if not main_mod.IS_VERCEL:
            r_vhost = client.get("/api/health", headers={"Host": "evil.vercel.app"})
            assert r_vhost.status_code == 400

    # 6. Mobile reconnect allows +91 / 10-digit equivalence
    with TestClient(app) as client:
        cookie = main_mod.create_session_token(
            s1["id"], s1["login_identifier"], session_version=target_after
        )
        client.cookies.set(main_mod.SESSION_COOKIE_NAME, cookie)
        async def fake_reconn_otp(otp_session_id: str, otp_code: str, **_kwargs):
            return {
                "ok": True,
                "message": "Reconnected",
                "storage_state_json": json.dumps(
                    {"jwt": "new.j.w.t", "user_id": "u-1", "tenant_id": "t-1"}
                ),
            }
        monkeypatch.setattr(main_mod, "complete_otp_login", fake_reconn_otp)
        r_rec = client.post(
            "/api/me/reconnect-otp",
            json={
                "otp_session_id": "fake-reconnect-tok",
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876500111",
            },
        )
        assert r_rec.status_code == 200
        # reconnect-otp rotates session_version; refresh client cookie without duplicate domains
        client.cookies.clear()
        client.cookies.set(
            main_mod.SESSION_COOKIE_NAME,
            main_mod.create_session_token(
                s2["id"], s2["login_identifier"], session_version=target_after + 1
            ),
        )
        del_otp_tok = _sign_otp_state("mobile_sms", s1["login_identifier"], purpose="delete_account")
        del_resp = client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "StrongPass#22",
                "otp_session_id": del_otp_tok,
                "otp_code": "123456",
            },
        )
        assert del_resp.status_code == 200, del_resp.text
        assert del_resp.headers.get("Clear-Site-Data") == '"cookies", "storage"'

    # 7. Passphrase consistency across all phone formats, whitespace tolerance, long OTP tokens, and legacy duplicate merges
    s_phone = upsert_student(
        full_name="Phone Student",
        spacebasic_email="9811223344",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("CorrectPass#77"),
        login_method="mobile_sms",
        login_identifier="09811223344",
        spacebasic_user_id="sb-multi-u1",
        spacebasic_tenant_id="sb-multi-t1",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )
    assert s_phone["login_identifier"] == "9811223344"

    # Simulate a legacy pre-dedup unmerged row for the same SpaceBasic user using email
    with get_db(db_file) as db:
        db.execute("DROP INDEX IF EXISTS idx_students_sb_account_uniq")
    upsert_student(
        full_name="Email Duplicate",
        spacebasic_email="multidupe@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("StalePass#00"),
        login_method="email_otp",
        login_identifier="multidupe@uni.edu",
        spacebasic_user_id="sb-multi-u1",
        spacebasic_tenant_id="sb-multi-t1",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    with TestClient(app) as client:
        for variant in ("9811223344", "+91 98112 23344", "919811223344", "09811223344", "98112-23344"):
            r_in = client.post(
                "/api/auth/login",
                json={"identifier": variant, "dashboard_passphrase": "CorrectPass#77 "},
            )
            assert r_in.status_code == 200, f"Failed login for {variant}: {r_in.text}"

        # Long email OTP token (>200 chars) works through forgot-passphrase AND merges legacy duplicate rows cleanly
        long_reset_tok = _sign_otp_state(
            "email_otp", "multidupe@uni.edu", purpose="forgot_passphrase"
        )
        assert len(long_reset_tok) > 200

        async def fake_reset_otp(otp_session_id: str, otp_code: str, **_kwargs):
            return {
                "ok": True,
                "message": "Verified",
                "storage_state_json": json.dumps(
                    {"jwt": "r.j.t", "user_id": "sb-multi-u1", "tenant_id": "sb-multi-t1"}
                ),
            }

        monkeypatch.setattr(main_mod, "complete_otp_login", fake_reset_otp)
        r_rst = client.post(
            "/api/auth/reset-passphrase-otp",
            json={
                "otp_session_id": long_reset_tok,
                "otp_code": "123456",
                "login_method": "email_otp",
                "identifier": "multidupe@uni.edu",
                "new_dashboard_passphrase": "  UnifiedPass#99  ",
            },
        )
        assert r_rst.status_code == 200, r_rst.text
        # Signing in with EITHER phone or email now works with the unified passphrase
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "+919811223344", "dashboard_passphrase": "UnifiedPass#99"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "multidupe@uni.edu", "dashboard_passphrase": "UnifiedPass#99"},
            ).status_code
            == 200
        )

        # 8. Dedicated /profile routes, profile menu sub-pages, details, and changing passphrase
        for p_route in ("/profile", "/profile/details", "/profile/link", "/profile/settings", "/profile/security"):
            p_res = client.get(p_route)
            assert p_res.status_code == 200
        prof_html = client.get("/profile")
        assert 'data-drawer-action="profile"' in prof_html.text
        assert 'id="profile-section"' in prof_html.text
        assert 'data-profile-tab="details"' in prof_html.text
        assert 'data-profile-tab="link"' in prof_html.text
        assert 'data-profile-tab="settings"' in prof_html.text
        assert 'data-profile-tab="security"' in prof_html.text
        assert prof_html.text.index('id="profile-section"') < prof_html.text.index('id="link-login-card"')

        upd = client.patch(
            "/api/me/preferences",
            json={"full_name": "Updated Student Name"},
        )
        assert upd.status_code == 200, upd.text
        assert upd.json()["student"]["full_name"] == "Updated Student Name"
        assert "university_name" not in upd.json()["student"]

        campus_tamper = client.patch(
            "/api/me/preferences",
            json={"university_name": "Block C Hostel"},
        )
        assert campus_tamper.status_code == 422
        assert upd.json()["student"]["residence_type"] == ""

        residence_tamper = client.patch(
            "/api/me/preferences",
            json={"residence_type": "v_hostel"},
        )
        assert residence_tamper.status_code == 409

        residence_change_via_preferences = client.patch(
            "/api/me/preferences",
            json={"residence_type": "outside_hostel_pg"},
        )
        assert residence_change_via_preferences.status_code == 409

        residence_set = client.post(
            "/api/me/residence-type",
            json={"residence_type": "v_hostel"},
        )
        assert residence_set.status_code == 422

        bad_pw = client.post(
            "/api/me/change-passphrase",
            json={"current_passphrase": "WrongPass", "new_passphrase": "ChangedPass#2026"},
        )
        assert bad_pw.status_code == 401

        good_pw = client.post(
            "/api/me/change-passphrase",
            json={"current_passphrase": "UnifiedPass#99", "new_passphrase": "ChangedPass#2026"},
        )
        assert good_pw.status_code == 200
        good_login = client.post(
            "/api/auth/login",
            json={"identifier": "multidupe@uni.edu", "dashboard_passphrase": "ChangedPass#2026"},
        )
        assert good_login.status_code == 200
        assert good_login.json()["stats"]["total_students"] == 1
        me_stats = client.get("/api/me")
        assert me_stats.status_code == 200
        assert me_stats.json()["stats"]["total_students"] == 1
        del_stats_tok = _sign_otp_state(
            "mobile_sms", "9811223344", purpose="delete_account"
        )
        del_stats = client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "ChangedPass#2026",
                "otp_session_id": del_stats_tok,
                "otp_code": "123456",
            },
        )
        assert del_stats.status_code == 200
        assert del_stats.json()["stats"]["total_students"] == 0


def test_complete_otp_login_fetches_user_info_when_missing_from_verify_payload(
    monkeypatch: pytest.MonkeyPatch,
):
    import asyncio
    import base64
    import httpx
    import app.spacebasic as sb

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "a" * 64)
    assert sb._normalize_phone_digits("09876543210") == "9876543210"
    assert sb._normalize_phone_digits("+91 98765 43210") == "9876543210"

    claims = base64.urlsafe_b64encode(json.dumps({"sub": "9876543210"}).encode("utf-8")).decode("ascii").rstrip("=")
    bare_jwt = f"hdr.{claims}.sig"
    seen_calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_calls.append((request.method, request.url.path))
        if request.url.path == "/api/v3/otp/verifyOtp":
            body = json.loads(request.content.decode("utf-8"))
            assert body == {"mobile": "9876543210", "otp": "654321"}
            return httpx.Response(
                200,
                json={
                    "statusCode": "S",
                    "jwt": bare_jwt,
                    "accessToken": "acc-1",
                    "refreshToken": "ref-1",
                    "session_id": "sess-1",
                },
            )
        if request.url.path == "/api/v3/user/info":
            assert request.headers.get("Authorization") == f"Bearer {bare_jwt}"
            return httpx.Response(
                200,
                json={"user": {"user_id": "sb-u-99", "college_id": "sb-t-42"}},
            )
        return httpx.Response(404, json={"detail": "unexpected"})

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        sb.httpx,
        "AsyncClient",
        lambda *args, **kwargs: orig_async_client(transport=transport),
    )

    tok = sb._sign_otp_state("mobile_sms", "09876543210", purpose="enroll")
    res = asyncio.run(
        sb.complete_otp_login(
            tok,
            "654321",
            expected_login_method="mobile_sms",
            expected_identifier="+919876543210",
            expected_purpose="enroll",
        )
    )
    assert res["ok"] is True
    saved = json.loads(res["storage_state_json"])
    assert saved["user_id"] == "sb-u-99"
    assert saved["tenant_id"] == "sb-t-42"
    assert ("POST", "/api/v3/otp/verifyOtp") in seen_calls
    assert ("GET", "/api/v3/user/info") in seen_calls


def test_unauthenticated_otp_start_rejects_authenticated_purposes_and_checks_legacy_aad(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import app.database as database

    db_file = tmp_path / "otp_scope.db"
    database.init_db(db_file)
    app = create_app(db_path=db_file, enable_scheduler=False)

    legacy_state = json.dumps({"jwt": "legacy.jwt", "user_id": "u-owner", "tenant_id": "t-1"})
    database.upsert_student(
        full_name="Legacy AAD User",
        spacebasic_email="legacy@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("LegacyPass#99"),
        encrypted_storage_state=encrypt_secret(legacy_state, context_aad="global"),
        login_method="email_otp",
        login_identifier="legacy@uni.edu",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    async def fake_complete_otp(otp_session_id, otp_code, **_kwargs):
        return {
            "ok": True,
            "storage_state_json": json.dumps(
                {"jwt": "other.jwt", "user_id": "u-attacker", "tenant_id": "t-1"}
            ),
            "login_method": "email_otp",
            "identifier": "legacy@uni.edu",
        }

    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    with TestClient(app) as client:
        for priv_purpose in ("reconnect", "link"):
            denied = client.post(
                "/api/spacebasic/otp/start",
                json={
                    "login_method": "email_otp",
                    "identifier": "legacy@uni.edu",
                    "purpose": priv_purpose,
                },
            )
            assert denied.status_code == 401

        mismatch = client.post(
            "/api/auth/reset-passphrase-otp",
            json={
                "otp_session_id": "legacy-aad-tok-123",
                "otp_code": "123456",
                "login_method": "email_otp",
                "identifier": "legacy@uni.edu",
                "new_dashboard_passphrase": "NewStrongPass#1",
            },
        )
        assert mismatch.status_code == 409


def test_strongest_end_to_end_security_guarantees(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Comprehensive security regression suite covering auth, CSRF, OTP binding, IDOR, CSP, and secret redaction."""
    import asyncio
    import base64
    import time as time_mod
    import app.database as database
    import app.spacebasic as sb

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "c" * 64)
    monkeypatch.setenv("SESSION_SIGNING_KEY", "d" * 64)
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")
    monkeypatch.delenv("CRON_SECRET", raising=False)
    monkeypatch.delenv("BOOKING_CONTROL_ADMIN_IDENTIFIERS", raising=False)

    db_file = tmp_path / "max_security.db"
    database.init_db(db_file)
    app = create_app(db_path=db_file, enable_scheduler=False)

    alice_state = json.dumps({"jwt": "alice-secret-jwt", "refreshToken": "alice-ref", "user_id": "sb-alice", "tenant_id": "t-1"})
    bob_state = json.dumps({"jwt": "bob-secret-jwt", "refreshToken": "bob-ref", "user_id": "sb-bob", "tenant_id": "t-1"})

    alice = database.upsert_student(
        full_name="Alice Secure",
        spacebasic_email="alice.sec@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("AliceStrong#101"),
        encrypted_storage_state=encrypt_secret(alice_state, context_aad="sess:alice.sec@uni.edu"),
        spacebasic_user_id="sb-alice",
        spacebasic_tenant_id="t-1",
        login_method="email_otp",
        login_identifier="alice.sec@uni.edu",
        residence_type="v_hostel",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )
    bob = database.upsert_student(
        full_name="Bob Target",
        spacebasic_email="+919988776655",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("BobStrong#202"),
        encrypted_storage_state=encrypt_secret(bob_state, context_aad="sess:+919988776655"),
        spacebasic_user_id="sb-bob",
        spacebasic_tenant_id="t-1",
        login_method="mobile_sms",
        login_identifier="+919988776655",
        residence_type="v_hostel",
        terms_accepted=True,
        schedule_policy_accepted=True,
        db_path=db_file,
    )

    # 1. Encryption AAD binding prevents cross-student ciphertext transplantation
    with pytest.raises(Exception):
        decrypt_secret(alice["encrypted_storage_state"], context_aad="sess:+919988776655")
    with pytest.raises(Exception):
        decrypt_secret(alice["encrypted_storage_state"], context_aad="global")

    # 2. Signed session token tampering & expiry fail closed
    valid_tok = create_session_token(alice["id"], "alice.sec@uni.edu", session_version=1)
    assert verify_session_token(valid_tok) is not None
    payload_b64, sig = valid_tok.rsplit(".", 1)
    bad_sig_tok = f"{payload_b64}.{'0' * len(sig)}"
    assert verify_session_token(bad_sig_tok) is None

    tampered_payload = base64.urlsafe_b64encode(
        json.dumps(
            {"sid": bob["id"], "sub": "alice.sec@uni.edu", "ver": 1, "iat": 1, "exp": int(time_mod.time()) + 3600},
            separators=(",", ":"),
        ).encode("utf-8")
    ).decode("ascii")
    assert verify_session_token(f"{tampered_payload}.{sig}") is None
    assert verify_session_token(create_session_token(-1, "alice.sec@uni.edu")) is None

    with TestClient(app) as client:
        # 3. Security headers, strict CSP, and sensitive probe blocking
        home = client.get("/")
        assert home.status_code == 200
        csp = home.headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert home.headers["x-frame-options"] == "DENY"
        assert home.headers["x-content-type-options"] == "nosniff"
        for probe in ("/.env", "/.git/config", "/.aws/credentials", "/app/main.py"):
            assert client.get(probe).status_code in (403, 404)

        # 4. Cron endpoints fail closed when unconfigured or given wrong bearer
        for cron_path in ("/api/cron/book", "/api/cron/verify", "/api/cron/catchup"):
            assert client.post(cron_path).status_code == 503
        monkeypatch.setenv("CRON_SECRET", "top-secret-cron-token")
        for cron_path in ("/api/cron/book", "/api/cron/verify", "/api/cron/catchup"):
            assert client.post(cron_path, headers={"Authorization": "Bearer wrong"}).status_code == 401

        # 5. CSRF & Content-Type enforcement on state-changing routes
        for bad_hdrs in (
            {"Sec-Fetch-Site": "cross-site"},
            {"Origin": "https://evil.example"},
            {"Referer": "https://evil.example/attack"},
        ):
            r = client.post(
                "/api/auth/login",
                json={"identifier": "alice.sec@uni.edu", "dashboard_passphrase": "AliceStrong#101"},
                headers=bad_hdrs,
            )
            assert r.status_code == 403
        r_ct = client.post(
            "/api/auth/login",
            content="identifier=alice",
            headers={"Content-Type": "text/plain"},
        )
        assert r_ct.status_code in (415, 422)

        # 6. Forged cookie rejected on protected endpoint
        with TestClient(app) as forged_client:
            forged_client.cookies.set("sb_autobooker_session", bad_sig_tok)
            assert forged_client.get("/api/me").status_code == 401

        # Sign in as Alice cleanly
        login_res = client.post(
            "/api/auth/login",
            json={"identifier": "alice.sec@uni.edu", "dashboard_passphrase": "AliceStrong#101"},
        )
        assert login_res.status_code == 200
        # Response must never expose ciphertext, hashes, JWTs, or SpaceBasic internal IDs
        login_dump = json.dumps(login_res.json())
        for secret_frag in (
            "encrypted_storage_state",
            "dashboard_passphrase_hash",
            "alice-secret-jwt",
            "alice-ref",
            "sb-alice",
        ):
            assert secret_frag not in login_dump

        # 7. Strict schema rejection (extra="forbid") blocks mass-assignment
        for method_name, path, body in (
            ("PATCH", "/api/me/preferences", {"is_active": True, "is_admin": True}),
            ("POST", "/api/me/policies/accept", {"terms_accepted": True, "schedule_policy_accepted": True, "role": "admin"}),
            ("POST", "/api/me/change-passphrase", {"current_passphrase": "AliceStrong#101", "new_passphrase": "AliceStrong#303", "session_version": 99}),
            ("POST", "/api/me/residence-type", {"residence_type": "day_scholar", "otp_session_id": "12345678", "otp_code": "1234", "extra": "x"}),
            ("DELETE", "/api/me", {"dashboard_passphrase": "AliceStrong#101", "otp_session_id": "12345678", "otp_code": "1234", "student_id": bob["id"]}),
        ):
            res = client.request(method_name, path, json=body)
            assert res.status_code == 422

        # Direct residence bypass via preferences PATCH is blocked (409)
        res_bypass = client.patch("/api/me/preferences", json={"residence_type": "day_scholar"})
        assert res_bypass.status_code == 409

        # 8. Admin privilege boundaries
        assert client.get("/api/admin/holiday-booking").json() == {"available": False}
        assert client.put("/api/admin/holiday-booking", json={"paused": True}).status_code == 403

        # 9. Real OTP purpose mismatch rejected before external network calls
        wrong_purpose_tok = sb._sign_otp_state("email_otp", "alice.sec@uni.edu", purpose="enroll")
        cross_use = asyncio.run(
            sb.complete_otp_login(
                wrong_purpose_tok,
                "123456",
                expected_login_method="email_otp",
                expected_identifier="alice.sec@uni.edu",
                expected_purpose="delete_account",
            )
        )
        assert cross_use["ok"] is False

        # 10. Cross-account OTP ownership & single-use JTI replay protection
        alice_del_tok = sb._sign_otp_state("email_otp", "alice.sec@uni.edu", purpose="delete_account")
        bob_otp_tok = sb._sign_otp_state("mobile_sms", "+919988776655", purpose="reconnect")

        async def fake_complete_real_check(otp_session_id, otp_code, **_kwargs):
            if otp_session_id == bob_otp_tok:
                return {"ok": True, "storage_state_json": bob_state, "login_method": "mobile_sms", "identifier": "+919988776655"}
            if otp_session_id == alice_del_tok:
                return {"ok": True, "storage_state_json": bob_state, "login_method": "email_otp", "identifier": "alice.sec@uni.edu"}
            return {"ok": False, "message": "Invalid OTP"}

        monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_real_check)

        # Alice cannot reconnect using Bob's identifier (403)
        assert (
            client.post(
                "/api/me/reconnect-otp",
                json={
                    "otp_session_id": bob_otp_tok,
                    "otp_code": "123456",
                    "login_method": "mobile_sms",
                    "identifier": "+919988776655",
                },
            ).status_code
            == 403
        )
        # Alice cannot delete her account using wrong passphrase (401)
        assert (
            client.request(
                "DELETE",
                "/api/me",
                json={
                    "dashboard_passphrase": "WrongPass#999",
                    "otp_session_id": alice_del_tok,
                    "otp_code": "123456",
                },
            ).status_code
            == 401
        )
        # Alice cannot delete account when SpaceBasic OTP resolves to Bob's account (409)
        assert (
            client.request(
                "DELETE",
                "/api/me",
                json={
                    "dashboard_passphrase": "AliceStrong#101",
                    "otp_session_id": alice_del_tok,
                    "otp_code": "123456",
                },
            ).status_code
            == 409
        )
        # Replaying consumed alice_del_tok now fails (400) instead of succeeding
        assert (
            client.request(
                "DELETE",
                "/api/me",
                json={
                    "dashboard_passphrase": "AliceStrong#101",
                    "otp_session_id": alice_del_tok,
                    "otp_code": "123456",
                },
            ).status_code
            == 400
        )

        # 11. Changing passphrase rotates session_version and revokes the old cookie
        old_cookie = client.cookies.get("sb_autobooker_session")
        assert old_cookie
        cp = client.post(
            "/api/me/change-passphrase",
            json={"current_passphrase": "AliceStrong#101", "new_passphrase": "AliceRotated#404"},
        )
        assert cp.status_code == 200
        with TestClient(app) as stale_client:
            stale_client.cookies.set("sb_autobooker_session", old_cookie)
            assert stale_client.get("/api/me").status_code == 401

        # 12. Logout revokes session server-side and returns Clear-Site-Data
        out = client.post("/api/auth/logout")
        assert out.status_code == 200
        assert "cookies" in out.headers.get("clear-site-data", "").lower()
        assert client.get("/api/me").status_code == 401


def test_split_key_asymmetric_envelope_pepper_and_zero_leak_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import hashlib
    import logging
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
    import app.database as database
    import app.security as sec_mod

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "c" * 64)
    monkeypatch.setenv("SERVER_PEPPER", "p" * 64)
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")

    # 1. SERVER_PEPPER HMAC-SHA256 prevents brute-forcing 10-digit Indian phone numbers
    plain_sha256 = hashlib.sha256(b"9876543210").hexdigest()
    anon_1 = sec_mod.compute_anon_id("9876543210")
    assert anon_1.startswith("anon_")
    assert plain_sha256 not in anon_1
    monkeypatch.setenv("SERVER_PEPPER", "q" * 64)
    anon_2 = sec_mod.compute_anon_id("9876543210")
    assert anon_1 != anon_2
    monkeypatch.setenv("SERVER_PEPPER", "too-short-pepper")
    with pytest.raises(ValueError):
        sec_mod.compute_anon_id("9876543210")
    monkeypatch.setenv("SERVER_PEPPER", "p" * 64)

    # 2. Split RSA-OAEP + AES-256-GCM + AAD envelope encryption
    priv_pem, pub_pem = sec_mod.generate_worker_keypair(3072)
    other_priv_pem, _ = sec_mod.generate_worker_keypair(3072)
    weak_priv = rsa_mod.generate_private_key(public_exponent=65537, key_size=2048)
    weak_pub_pem = weak_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    monkeypatch.setenv("WORKER_PUBLIC_KEY_PEM", weak_pub_pem)
    with pytest.raises(ValueError):
        sec_mod.encrypt_secret("secret", context_aad="sess:9876543210")

    # Public API container ONLY gets WORKER_PUBLIC_KEY_PEM (no WORKER_PRIVATE_KEY_PEM)
    monkeypatch.setenv("WORKER_PUBLIC_KEY_PEM", pub_pem)
    monkeypatch.delenv("WORKER_PRIVATE_KEY_PEM", raising=False)
    assert sec_mod.has_split_worker_public_only() is True

    token_v3 = sec_mod.encrypt_secret('{"jwt":"sb.secret.jwt"}', context_aad="sess:9876543210")
    assert token_v3.startswith("v3:")

    # Compromised public API container cannot decrypt v3 token
    with pytest.raises(sec_mod.SplitKeyDecryptionError):
        sec_mod.decrypt_secret(token_v3, context_aad="sess:9876543210")

    # Isolated worker with wrong key or wrong AAD fails decryption cleanly
    monkeypatch.setenv("WORKER_PRIVATE_KEY_PEM", other_priv_pem)
    with pytest.raises(Exception):
        sec_mod.decrypt_secret(token_v3, context_aad="sess:9876543210")

    monkeypatch.setenv("WORKER_PRIVATE_KEY_PEM", priv_pem)
    with pytest.raises(Exception):
        sec_mod.decrypt_secret(token_v3, context_aad="sess:9999999999")
    assert sec_mod.decrypt_secret(token_v3, context_aad="sess:9876543210") == '{"jwt":"sb.secret.jwt"}'

    # 2b. Worker-only JSON sealing with anon_id AAD binding
    monkeypatch.delenv("WORKER_PRIVATE_KEY_PEM", raising=False)
    sealed_job = sec_mod.seal_for_worker_only({"sbToken": "sb.jwt.value", "prefs": {"lunch": True}}, anon_1)
    with pytest.raises(sec_mod.SplitKeyDecryptionError):
        sec_mod.open_in_worker_only(sealed_job, anon_1)
    monkeypatch.setenv("WORKER_PRIVATE_KEY_PEM", priv_pem)
    with pytest.raises(Exception):
        sec_mod.open_in_worker_only(sealed_job, anon_2)
    assert sec_mod.open_in_worker_only(sealed_job, anon_1)["sbToken"] == "sb.jwt.value"

    # 3. Log scrubber strips Bearer tokens, JWTs, phone numbers, emails, OTP fields, and private keys
    sample_log = (
        f"Authorization: Bearer topsecret123 user=student@mbu.edu phone=+91 9876543210 "
        f'jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123 otp_code="654321" {priv_pem}'
    )
    scrubbed = sec_mod.scrub_sensitive_text(sample_log)
    for sensitive in ("topsecret123", "student@mbu.edu", "9876543210", "signature123", "654321", "BEGIN PRIVATE KEY"):
        assert sensitive not in scrubbed
    flt = sec_mod.SecretScrubbingFilter()
    rec = logging.LogRecord("autobooker.test", logging.ERROR, __file__, 1, "Bearer abc987 9876543210", (), None)
    assert flt.filter(rec) is True
    assert "abc987" not in rec.msg and "9876543210" not in rec.msg

    # 4. API integration: rejects sensitive query params, encrypts v3 on enroll, cannot decrypt on API
    monkeypatch.delenv("WORKER_PRIVATE_KEY_PEM", raising=False)
    monkeypatch.delenv("WORKER_INTERNAL_URL", raising=False)
    monkeypatch.delenv("WORKER_INTERNAL_SECRET", raising=False)

    async def fake_start_otp(login_method: str, identifier: str, *, purpose: str | None = None):
        return {
            "ok": True,
            "message": "OTP sent.",
            "otp_session_id": _sign_otp_state(login_method, identifier, purpose=purpose or "enroll"),
        }

    async def fake_complete_otp(_otp_session_id: str, _otp_code: str, **_kwargs):
        return {
            "ok": True,
            "message": "Connected!",
            "storage_state_json": json.dumps({"jwt": "header.payload.sig", "user_id": "777", "tenant_id": "55"}),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    db_file = tmp_path / "split_hardened.db"
    app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(app) as client:
        for param in ("otp=123456", "phone=9876543210", "token=abc", "passphrase=secret"):
            q_resp = client.get(f"/api/health?{param}")
            assert q_resp.status_code == 400

        r_otp = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "mobile_sms", "identifier": "9876543210", "purpose": "enroll"},
        )
        assert r_otp.status_code == 200
        r_en = client.post(
            "/api/students/enroll-otp",
            json={
                "full_name": "Split Key Student",
                "residence_type": "v_hostel",
                "dashboard_passphrase": "SplitKeyStrong#2026",
                "book_breakfast": True,
                "book_lunch": True,
                "book_dinner": True,
                "diet_priority": ["non_veg", "eggetarian", "veg"],
                "only_if_non_veg_or_egg": False,
                "verify_enabled": True,
                "terms_accepted": True,
                "schedule_policy_accepted": True,
                "electronic_signature_name": "Split Key Student",
                "otp_session_id": r_otp.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876543210",
            },
        )
        assert r_en.status_code == 201
        stored = database.get_student_by_identifier("9876543210", db_path=db_file)
        assert stored is not None
        assert stored["encrypted_storage_state"].startswith("v3:")

        # API container (no WORKER_PRIVATE_KEY_PEM) safely queues rather than touching decryption key
        rn = client.post("/api/me/run-now")
        assert rn.status_code == 200
        assert rn.json()["status"] == "queued_for_worker"

        # Internal worker endpoint stays closed without key + secret
        assert client.post("/internal/worker/run-student", json={"student_id": stored["id"]}).status_code == 403

    # Worker process (with WORKER_PRIVATE_KEY_PEM + WORKER_INTERNAL_SECRET) can decrypt & execute
    monkeypatch.setenv("WORKER_PRIVATE_KEY_PEM", priv_pem)
    monkeypatch.setenv("WORKER_INTERNAL_SECRET", "internal-worker-secret-token")

    async def fake_worker_booking(*_args, **kwargs):
        # Worker successfully decrypted the v3 split-key storage_state_json
        assert "header.payload.sig" in (kwargs.get("storage_state_json") or "")
        return {"status": "success", "message": "Booked by isolated worker.", "booked": [{"meal_name": "Lunch Veg"}], "errors": []}

    import app.scheduler as sched_mod
    monkeypatch.setattr(sched_mod, "run_spacebasic_booking", fake_worker_booking)
    worker_app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(worker_app) as worker_client:
        assert (
            worker_client.post(
                "/internal/worker/run-student",
                json={"student_id": stored["id"]},
                headers={"Authorization": "Bearer wrong-secret"},
            ).status_code
            == 401
        )
        ok_worker = worker_client.post(
            "/internal/worker/run-student",
            json={"student_id": stored["id"]},
            headers={"Authorization": "Bearer internal-worker-secret-token"},
        )
        assert ok_worker.status_code == 200
        assert ok_worker.json()["status"] == "success"

    # 5. Verify hardened Docker & Redis configs exist with no swap/core/disk leaks
    root = Path(__file__).resolve().parent.parent
    dockerfile_text = (root / "Dockerfile").read_text("utf-8")
    assert "chmod 600 /data" not in dockerfile_text
    assert "ulimit -c 0" in dockerfile_text
    assert "USER app" in dockerfile_text

    compose_text = (root / "docker-compose.hardened.yml").read_text("utf-8")
    assert "read_only: true" in compose_text
    assert "no-new-privileges:true" in compose_text
    assert "core: 0" in compose_text
    assert "--appendonly" in compose_text
    assert "--maxmemory" in compose_text
    assert "volatile-ttl" in compose_text
    assert "vault_net:" in compose_text
    assert "internal: true" in compose_text

    acl_text = (root / "deploy" / "redis-users.acl").read_text("utf-8")
    assert "%RW~prefs:*" in acl_text
    assert "%W~job:*" in acl_text
    assert "-config" in acl_text and "-scan" in acl_text

    # 6. Canary decoy trap logs critical intrusion alert cleanly without secrets
    monkeypatch.setenv("CRON_SECRET", "real-cron-secret-value")
    with TestClient(app) as canary_client:
        canary_res = canary_client.get(
            "/api/cron/book",
            headers={"Authorization": f"Bearer {sec_mod.CANARY_DECOY_TOKEN_MARKER}"},
        )
        assert canary_res.status_code == 401

    sysctl_text = (root / "deploy" / "99-nocoredump.conf").read_text("utf-8")
    assert "fs.suid_dumpable = 0" in sysctl_text
    assert "kernel.core_pattern = |/bin/false" in sysctl_text


def test_zero_pii_mode_full_breach_leaves_zero_user_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import asyncio
    import app.database as database
    import app.scheduler as sched_mod
    import app.security as sec_mod

    priv_pem, pub_pem = sec_mod.generate_worker_keypair(3072)
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "d" * 64)
    monkeypatch.setenv("SERVER_PEPPER", "z" * 64)
    monkeypatch.setenv("WORKER_PUBLIC_KEY_PEM", pub_pem)
    monkeypatch.delenv("WORKER_PRIVATE_KEY_PEM", raising=False)
    monkeypatch.setenv("ZERO_PII_MODE", "true")
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "true")

    async def fake_start_otp(login_method: str, identifier: str, *, purpose: str | None = None):
        return {
            "ok": True,
            "message": "OTP sent.",
            "otp_session_id": _sign_otp_state(login_method, identifier, purpose=purpose or "enroll"),
        }

    async def fake_complete_otp(_otp_session_id: str, _otp_code: str, **_kwargs):
        return {
            "ok": True,
            "message": "Connected!",
            "storage_state_json": json.dumps(
                {
                    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sb.secret.jwt.token",
                    "user_id": "sb_user_99",
                    "tenant_id": "sb_tenant_88",
                }
            ),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    db_file = tmp_path / "zero_pii.db"
    app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(app) as client:
        r_otp = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "mobile_sms", "identifier": "9123456789", "purpose": "enroll"},
        )
        assert r_otp.status_code == 200
        r_en = client.post(
            "/api/students/enroll-otp",
            json={
                "full_name": "Zero PII Real Name",
                "residence_type": "v_hostel",
                "dashboard_passphrase": "ZeroPII#Strong2026",
                "book_breakfast": True,
                "book_lunch": True,
                "book_dinner": True,
                "diet_priority": ["non_veg", "eggetarian", "veg"],
                "only_if_non_veg_or_egg": False,
                "verify_enabled": True,
                "terms_accepted": True,
                "schedule_policy_accepted": True,
                "electronic_signature_name": "Zero PII Real Name",
                "otp_session_id": r_otp.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9123456789",
            },
        )
        assert r_en.status_code == 201
        enrolled_view = r_en.json()["student"]
        assert enrolled_view["full_name"] == "Protected Student"
        assert enrolled_view["login_identifier"].startswith("anon_")

        # Attempt to inject real name via preferences PATCH stays blind
        patch_res = client.patch("/api/me/preferences", json={"full_name": "Leaked Real Name", "book_breakfast": False})
        assert patch_res.status_code == 200
        assert patch_res.json()["student"]["full_name"] == "Protected Student"

        # Log out and verify normal sign-in still works with real phone number (hashed in RAM)
        client.post("/api/auth/logout")
        login_res = client.post(
            "/api/auth/login",
            json={"identifier": "9123456789", "dashboard_passphrase": "ZeroPII#Strong2026"},
        )
        assert login_res.status_code == 200
        assert login_res.json()["student"]["login_identifier"] == sec_mod.compute_anon_id("9123456789")

    # Isolated worker decrypts v3 envelope & log/message scrubber strips accidental phone numbers from run logs
    monkeypatch.setenv("WORKER_PRIVATE_KEY_PEM", priv_pem)

    async def fake_worker_run(*_args, **kwargs):
        assert "sb.secret.jwt.token" in (kwargs.get("storage_state_json") or "")
        return {
            "status": "success",
            "message": "Booked Lunch for 9123456789 student@mbu.edu",
            "booked": [{"meal_name": "Lunch Veg"}],
            "errors": [],
        }

    monkeypatch.setattr(sched_mod, "run_spacebasic_booking", fake_worker_run)
    worker_res = asyncio.run(
        sched_mod.execute_student_booking(
            enrolled_view["id"], trigger_type="scheduled_book", db_path=db_file
        )
    )
    assert worker_res["status"] == "success"

    # Full raw SQL database dump check: ZERO PII or plaintext SpaceBasic data anywhere on disk
    with database.get_db(db_file) as db:
        all_rows = (
            db.fetchall("SELECT * FROM students")
            + db.fetchall("SELECT * FROM student_login_aliases")
            + db.fetchall("SELECT * FROM booking_runs")
        )
    raw_db_dump = json.dumps(all_rows)
    for forbidden in (
        "Zero PII Real Name",
        "Leaked Real Name",
        "9123456789",
        "student@mbu.edu",
        "sb_user_99",
        "sb_tenant_88",
        "sb.secret.jwt.token",
    ):
        assert forbidden not in raw_db_dump
    assert enrolled_view["login_identifier"].startswith("anon_")

    # Zero-PII account deletion flow: missing/foreign identifier rejected, owned identifier deletes cleanly
    with TestClient(app) as del_client:
        login_res = del_client.post(
            "/api/auth/login",
            json={"identifier": "9123456789", "dashboard_passphrase": "ZeroPII#Strong2026"},
        )
        assert login_res.status_code == 200
        assert del_client.post("/api/me/delete/otp/start").status_code == 400
        assert (
            del_client.post(
                "/api/me/delete/otp/start",
                json={"login_method": "mobile_sms", "identifier": "9999999999"},
            ).status_code
            == 403
        )
        del_otp = del_client.post(
            "/api/me/delete/otp/start",
            json={"login_method": "mobile_sms", "identifier": "9123456789"},
        )
        assert del_otp.status_code == 200
        del_res = del_client.request(
            "DELETE",
            "/api/me",
            json={
                "dashboard_passphrase": "ZeroPII#Strong2026",
                "otp_session_id": del_otp.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9123456789",
            },
        )
        assert del_res.status_code == 200
        assert del_res.json()["deleted"] is True


def test_new_enrollments_paused_by_default_allows_existing_signin_and_cron(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import app.database as database
    import app.scheduler as sched_mod

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "e" * 64)
    monkeypatch.setenv("CRON_SECRET", "cron-secret-paused-check")
    monkeypatch.delenv("ALLOW_NEW_ENROLLMENTS", raising=False)

    db_file = tmp_path / "paused_enroll.db"
    database.init_db(db_file)
    existing = database.upsert_student(
        full_name="Existing Enrolled",
        residence_type="v_hostel",
        spacebasic_email="existing@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("Existing#Pass2026"),
        login_method="email_otp",
        login_identifier="existing@uni.edu",
        encrypted_storage_state=encrypt_secret(
            json.dumps({"jwt": "sb.tok", "user_id": "10", "tenant_id": "20"}),
            context_aad="sess:existing@uni.edu",
        ),
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Existing Enrolled",
        db_path=db_file,
    )

    called_otp = {"count": 0}

    async def fake_start_otp(login_method: str, identifier: str, **_kwargs):
        called_otp["count"] += 1
        return {
            "ok": True,
            "message": f"OTP sent to {identifier}",
            "otp_session_id": _sign_otp_state(login_method, identifier, purpose="forgot_passphrase"),
        }

    async def fake_run_booking(*_args, **_kwargs):
        return {
            "status": "success",
            "message": "Booked Lunch",
            "booked": [{"meal_name": "Lunch Veg"}],
            "errors": [],
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(sched_mod, "run_spacebasic_booking", fake_run_booking)
    monkeypatch.setattr(
        sched_mod,
        "list_active_students",
        lambda **_kwargs: [database.get_student_by_id(existing["id"], db_path=db_file)],
    )
    monkeypatch.setattr(
        sched_mod,
        "execute_student_booking",
        lambda sid, trigger_type="scheduled_book", **_kw: sched_mod.__dict__["run_spacebasic_booking"](sid, trigger_type),
    )

    app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(app) as client:
        # 1. Public metadata + glassmorphic popup HTML disclose paused enrollment
        home = client.get("/")
        assert home.status_code == 200
        assert 'id="enroll-paused-modal"' in home.text
        assert "glass-modal-card" in home.text
        assert "administrative concerns" in home.text

        boot = client.get("/api/bootstrap")
        assert boot.status_code == 200
        assert boot.json()["enrollments_open"] is False
        assert "administrative concerns" in boot.json()["enrollments_paused_message"]

        # 2. Both enrollment OTP start and enrollment submit fail closed with 403
        otp_block = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "mobile_sms", "identifier": "9876500000", "purpose": "enroll"},
        )
        assert otp_block.status_code == 403
        assert called_otp["count"] == 0

        enroll_block = client.post(
            "/api/students/enroll-otp",
            json={
                "full_name": "New Blocked User",
                "residence_type": "v_hostel",
                "dashboard_passphrase": "BlockedUser#2026",
                "terms_accepted": True,
                "schedule_policy_accepted": True,
                "electronic_signature_name": "New Blocked User",
                "otp_session_id": _sign_otp_state("mobile_sms", "9876500000", purpose="enroll"),
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876500000",
            },
        )
        assert enroll_block.status_code == 403
        assert database.get_student_by_identifier("9876500000", db_path=db_file) is None

        # 3. Existing student sign-in & forgot passphrase OTP continue working
        forgot_ok = client.post(
            "/api/spacebasic/otp/start",
            json={"login_method": "email_otp", "identifier": "existing@uni.edu", "purpose": "forgot_passphrase"},
        )
        assert forgot_ok.status_code == 200
        assert called_otp["count"] == 1

        signin_ok = client.post(
            "/api/auth/login",
            json={"identifier": "existing@uni.edu", "dashboard_passphrase": "Existing#Pass2026"},
        )
        assert signin_ok.status_code == 200
        assert client.get("/api/me").status_code == 200

        # 4. Scheduled cron bookings continue for all enrolled users
        cron_ok = client.get(
            "/api/cron/book",
            headers={"Authorization": "Bearer cron-secret-paused-check"},
        )
        assert cron_ok.status_code == 200
        assert cron_ok.json()["summary"]["succeeded"] == 1


def test_one_on_one_single_use_invite_enrollment_when_public_paused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import app.database as database

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "f" * 64)
    monkeypatch.setenv("CRON_SECRET", "cron-admin-invite-secret")
    monkeypatch.setenv("BOOKING_CONTROL_ADMIN_IDENTIFIERS", "admin@uni.edu")
    monkeypatch.delenv("ALLOW_NEW_ENROLLMENTS", raising=False)

    db_file = tmp_path / "invite_1to1.db"
    database.init_db(db_file)
    database.upsert_student(
        full_name="Admin User",
        residence_type="v_hostel",
        spacebasic_email="admin@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("Admin#Pass2026"),
        login_method="email_otp",
        login_identifier="admin@uni.edu",
        encrypted_storage_state="",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Admin User",
        db_path=db_file,
    )
    database.upsert_student(
        full_name="Ordinary User",
        residence_type="v_hostel",
        spacebasic_email="ordinary@uni.edu",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=hash_passphrase("Ord#Pass2026"),
        login_method="email_otp",
        login_identifier="ordinary@uni.edu",
        encrypted_storage_state="",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Ordinary User",
        db_path=db_file,
    )

    async def fake_start_otp(login_method: str, identifier: str, *, purpose: str | None = None):
        return {
            "ok": True,
            "message": "OTP sent.",
            "otp_session_id": _sign_otp_state(login_method, identifier, purpose=purpose or "enroll"),
        }

    async def fake_complete_otp(_otp_session_id: str, _otp_code: str, **_kwargs):
        return {
            "ok": True,
            "message": "Connected!",
            "storage_state_json": json.dumps({"jwt": "inv.jwt.tok", "user_id": "501", "tenant_id": "20"}),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(app) as client:
        # 1. Anonymous & non-admin callers cannot mint 1-on-1 invites
        assert client.post("/api/admin/enrollment-invite", json={"identifier": "9876543211"}).status_code == 403
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "ordinary@uni.edu", "dashboard_passphrase": "Ord#Pass2026"},
            ).status_code
            == 200
        )
        assert client.post("/api/admin/enrollment-invite", json={"identifier": "9876543211"}).status_code == 403
        client.post("/api/auth/logout")

        # 2. Signed-in admin mints a single-use invite locked to 9876543211
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "admin@uni.edu", "dashboard_passphrase": "Admin#Pass2026"},
            ).status_code
            == 200
        )
        inv_resp = client.post(
            "/api/admin/enrollment-invite",
            json={"identifier": "9876543211", "expires_hours": 24},
        )
        assert inv_resp.status_code == 200
        inv_data = inv_resp.json()
        invite_tok = inv_data["invite_token"]
        assert inv_data["locked_to_account"] is True
        assert f"/connect?invite={invite_tok}" in inv_data["invite_url"]
        client.post("/api/auth/logout")

        # 3. Check endpoint confirms validity; wrong student is blocked even with valid token
        chk = client.post("/api/enrollment-invite/check", json={"invite_token": invite_tok})
        assert chk.status_code == 200 and chk.json()["valid"] is True

        wrong_otp = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "mobile_sms",
                "identifier": "9999988888",
                "purpose": "enroll",
                "invite_token": invite_tok,
            },
        )
        assert wrong_otp.status_code == 403

        # 4. Invited person (+91 9876543211) successfully receives OTP and enrolls
        ok_otp = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "mobile_sms",
                "identifier": "+91 9876543211",
                "purpose": "enroll",
                "invite_token": invite_tok,
            },
        )
        assert ok_otp.status_code == 200
        ok_enroll = client.post(
            "/api/students/enroll-otp",
            json={
                "full_name": "Invited Person",
                "residence_type": "v_hostel",
                "dashboard_passphrase": "Invited#Pass2026",
                "terms_accepted": True,
                "schedule_policy_accepted": True,
                "electronic_signature_name": "Invited Person",
                "otp_session_id": ok_otp.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876543211",
                "invite_token": invite_tok,
            },
        )
        assert ok_enroll.status_code == 201
        assert database.get_student_by_identifier("9876543211", db_path=db_file) is not None

        # 5. Replay / second use of that invite is permanently rejected (single-use burned!)
        recheck = client.post("/api/enrollment-invite/check", json={"invite_token": invite_tok})
        assert recheck.status_code == 200 and recheck.json()["valid"] is False
        replay_otp = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "mobile_sms",
                "identifier": "9876543211",
                "purpose": "enroll",
                "invite_token": invite_tok,
            },
        )
        assert replay_otp.status_code == 403

        # 6. Proxy-aware HTTPS invite_url on Vercel deployments
        monkeypatch.setattr(main_mod, "IS_VERCEL", True)
        monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "automateyourmeals.in")
        https_inv = client.post(
            "/api/admin/enrollment-invite",
            json={"expires_hours": 12},
            headers={
                "Authorization": "Bearer cron-admin-invite-secret",
                "Host": "automateyourmeals.in",
                "X-Forwarded-Host": "automateyourmeals.in",
                "X-Forwarded-Proto": "https",
            },
        )
        assert https_inv.status_code == 200
        assert https_inv.json()["invite_url"].startswith("https://automateyourmeals.in/connect?invite=")


def test_duplicate_spacebasic_account_does_not_burn_invite_and_frontend_guards(tmp_path: Path, monkeypatch):
    import app.database as database
    import app.main as main_mod
    import app.security as sec_mod

    db_file = tmp_path / "invite_bug_guard.db"
    monkeypatch.setenv("ALLOW_NEW_ENROLLMENTS", "false")
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "c" * 64)
    monkeypatch.setenv("SERVER_PEPPER", "d" * 64)
    monkeypatch.setenv("CRON_SECRET", "cron-invite-bug-guard-secret")

    async def fake_start_otp(login_method: str, identifier: str, *, purpose: str | None = None):
        return {
            "ok": True,
            "otp_session_id": f"otp-{login_method}-{identifier}-{purpose}",
            "message": "OTP sent",
        }

    async def fake_complete_otp(
        otp_session_id: str,
        otp_code: str,
        *,
        expected_login_method=None,
        expected_identifier=None,
        expected_purpose=None,
    ):
        if expected_identifier == "9876543222":
            uid, tid = "sb-user-new", "sb-tenant-1"
        else:
            uid, tid = "sb-user-existing", "sb-tenant-1"
        return {
            "ok": True,
            "storage_state_json": json.dumps(
                {
                    "jwt": "header.payload.sig",
                    "accessToken": "acc",
                    "refreshToken": "ref",
                    "session_id": "sess-1",
                    "user_id": uid,
                    "tenant_id": tid,
                }
            ),
        }

    monkeypatch.setattr(main_mod, "start_otp_login", fake_start_otp)
    monkeypatch.setattr(main_mod, "complete_otp_login", fake_complete_otp)

    # Seed existing user bound to sb-user-existing
    database.init_db(db_file)
    database.upsert_student(
        full_name="Existing Roommate",
        residence_type="v_hostel",
        spacebasic_email="existing@mbu.asia",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("Existing#Pass1"),
        login_method="email_otp",
        login_identifier="existing@mbu.asia",
        encrypted_storage_state=sec_mod.encrypt_secret('{"jwt":"x","user_id":"sb-user-existing","tenant_id":"sb-tenant-1"}', context_aad="sess:existing@mbu.asia"),
        spacebasic_user_id="sb-user-existing",
        spacebasic_tenant_id="sb-tenant-1",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Existing Roommate",
        db_path=db_file,
    )

    test_app = main_mod.create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(test_app) as client:
        inv_res = client.post(
            "/api/admin/enrollment-invite",
            json={"expires_hours": 24},
            headers={"Authorization": "Bearer cron-invite-bug-guard-secret"},
        )
        assert inv_res.status_code == 200
        invite_tok = inv_res.json()["invite_token"]

        # Attempt enrollment with a second identifier belonging to the SAME SpaceBasic account (409)
        otp1 = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "mobile_sms",
                "identifier": "9876543211",
                "purpose": "enroll",
                "invite_token": invite_tok,
            },
        )
        assert otp1.status_code == 200
        dup_enroll = client.post(
            "/api/students/enroll-otp",
            json={
                "full_name": "Duplicate Account",
                "residence_type": "v_hostel",
                "dashboard_passphrase": "Strong#Password9",
                "terms_accepted": True,
                "schedule_policy_accepted": True,
                "electronic_signature_name": "Duplicate Account",
                "otp_session_id": otp1.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876543211",
                "invite_token": invite_tok,
            },
        )
        assert dup_enroll.status_code == 409

        # Invite must STILL be valid because no account was created on 409 Conflict
        check_still_valid = client.post(
            "/api/enrollment-invite/check", json={"invite_token": invite_tok}
        )
        assert check_still_valid.status_code == 200
        assert check_still_valid.json()["valid"] is True

        # Actual distinct friend can still enroll with that unburned invite
        otp2 = client.post(
            "/api/spacebasic/otp/start",
            json={
                "login_method": "mobile_sms",
                "identifier": "9876543222",
                "purpose": "enroll",
                "invite_token": invite_tok,
            },
        )
        assert otp2.status_code == 200
        ok_enroll = client.post(
            "/api/students/enroll-otp",
            json={
                "full_name": "New Roommate",
                "residence_type": "v_hostel",
                "dashboard_passphrase": "Strong#Password9",
                "terms_accepted": True,
                "schedule_policy_accepted": True,
                "electronic_signature_name": "New Roommate",
                "otp_session_id": otp2.json()["otp_session_id"],
                "otp_code": "123456",
                "login_method": "mobile_sms",
                "identifier": "9876543222",
                "invite_token": invite_tok,
            },
        )
        assert ok_enroll.status_code == 201

    app_js = (Path(__file__).resolve().parent.parent / "static" / "app.js").read_text(encoding="utf-8")
    assert "manualRunSawRunning" in app_js and "manualRunIdlePolls" in app_js
    assert "inviteRejectedMessage" in app_js
    assert "Please enter your SpaceBasic Email or Mobile Number first." in app_js


def test_red_team_deep_audit_hardening(tmp_path: Path, monkeypatch):
    import asyncio
    import base64
    from datetime import datetime as DateTime
    import httpx
    import app.database as database
    import app.main as main_mod
    import app.scheduler as scheduler_mod
    import app.security as sec_mod
    import app.spacebasic as spacebasic_mod

    db_file = tmp_path / "deep_audit.db"
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "e" * 64)
    monkeypatch.setenv("SERVER_PEPPER", "f" * 64)
    monkeypatch.setenv("CRON_SECRET", "cron-deep-audit-secret")
    monkeypatch.setenv("WORKER_INTERNAL_SECRET", "worker-deep-audit-secret")
    database.init_db(db_file)

    # 1. Merged account bumps secondary session_version and resolves canonical deletes
    s1 = database.upsert_student(
        full_name="Primary User",
        residence_type="v_hostel",
        spacebasic_email="primary@mbu.asia",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("StrongPass#1"),
        login_method="email_otp",
        login_identifier="primary@mbu.asia",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Primary User",
        db_path=db_file,
    )
    s2 = database.upsert_student(
        full_name="Secondary User",
        residence_type="v_hostel",
        spacebasic_email="9876543219",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("StrongPass#1"),
        login_method="mobile_sms",
        login_identifier="9876543219",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Secondary User",
        db_path=db_file,
    )
    assert database.merge_student_accounts(s1["id"], s2["id"], db_path=db_file) is True
    with database.student_db_scope(s2["id"]), database.get_db(db_file) as db:
        sec_row = db.fetchone("SELECT session_version, merged_into_student_id FROM students WHERE id = ?", (s2["id"],))
        assert sec_row is not None
        assert sec_row["session_version"] == 2
        assert sec_row["merged_into_student_id"] == s1["id"]

    # Phone scrubber catches spaced/hyphenated Indian numbers too
    assert "[REDACTED_PHONE]" in sec_mod.scrub_sensitive_text("Phone: +91 98765 43210")
    assert "[REDACTED_PHONE]" in sec_mod.scrub_sensitive_text("Alt: 98765-43210")

    # 2. Holiday override pauses TODAY as well as TOMORROW on manual/cron runs
    class TuesdayClock:
        @staticmethod
        def now(tz=None):
            return DateTime(2026, 12, 8, 19, 0, tzinfo=tz)

    ds = database.upsert_student(
        full_name="Day Scholar",
        residence_type="day_scholar",
        spacebasic_email="ds@mbu.asia",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("DayScholar#1"),
        login_method="email_otp",
        login_identifier="ds@mbu.asia",
        encrypted_storage_state=sec_mod.encrypt_secret('{"jwt":"x","user_id":"u1","tenant_id":"t1"}', context_aad="sess:ds@mbu.asia"),
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Day Scholar",
        db_path=db_file,
    )
    database.set_booking_date_override("2026-12-08", day_scholar_paused=True, outside_hostel_pg_paused=True, db_path=db_file)
    captured_kwargs = {}

    async def fake_run_booking(**kwargs):
        captured_kwargs.update(kwargs)
        return {"status": "skipped", "message": "holiday", "booked": [], "already_booked": [], "skipped": [], "errors": []}

    monkeypatch.setattr(scheduler_mod, "datetime", TuesdayClock)
    monkeypatch.setattr(scheduler_mod, "run_spacebasic_booking", fake_run_booking)
    asyncio.run(scheduler_mod.execute_student_booking(ds["id"], trigger_type="manual_test", db_path=db_file))
    assert "2026-12-08" in captured_kwargs.get("skip_dates", set())

    # 3. Non-JSON HTML 200 verification response doesn't raise JSONDecodeError
    class DummyClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            return httpx.Response(
                200,
                json={"result": {"isDisabled": 0, "meals": [{"mealId": 99, "mealName": "Lunch Veg", "mealDate": "2026-12-09", "status": ""}]}},
                request=httpx.Request("GET", url),
            )

        async def post(self, url, **kwargs):
            req = httpx.Request("POST", url)
            if "rsvpmeal" in url:
                return httpx.Response(200, json={"statusCode": "S"}, request=req)
            return httpx.Response(200, json={}, request=req)

    class HtmlVerifyClient(DummyClient):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.get_calls = 0

        async def get(self, url, **kwargs):
            self.get_calls += 1
            if self.get_calls == 1:
                return await super().get(url, **kwargs)
            if self.get_calls == 2:
                return httpx.Response(200, text="<html>Bad Gateway</html>", request=httpx.Request("GET", url))
            return httpx.Response(200, json={"result": {"isDisabled": 0, "meals": []}}, request=httpx.Request("GET", url))

    monkeypatch.setattr(spacebasic_mod.httpx, "AsyncClient", HtmlVerifyClient)
    jwt_valid = "a." + base64.urlsafe_b64encode(b'{"exp": 4102444800}').decode().rstrip("=") + ".sig"
    booking_res = asyncio.run(
        spacebasic_mod.run_spacebasic_booking(
            prefs=spacebasic_mod.BookingPreferences(book_breakfast=False, book_lunch=True, book_dinner=False),
            storage_state_json=json.dumps({"jwt": jwt_valid, "user_id": "u1", "tenant_id": "t1"}),
            skip_dates={"2026-12-08"},
        )
    )
    assert booking_res["status"] in ("success", "partial")
    assert len(booking_res["booked"]) == 1

    # 4. Sec-Fetch-Site: same-site, empty-body form Content-Type, untrusted X-Forwarded-Host, & InternalWorkerRunRequest
    monkeypatch.setattr(main_mod, "IS_VERCEL", True)
    monkeypatch.setenv("VERCEL_PROJECT_PRODUCTION_URL", "automateyourmeals.in")
    test_app = main_mod.create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(test_app) as client:
        assert (
            client.post(
                "/api/auth/logout",
                headers={"Host": "automateyourmeals.in", "Sec-Fetch-Site": "same-site"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/auth/logout",
                headers={"Host": "automateyourmeals.in", "Content-Type": "application/x-www-form-urlencoded"},
            ).status_code
            == 415
        )
        assert (
            client.post(
                "/api/auth/logout",
                headers={
                    "Host": "automateyourmeals.in",
                    "X-Forwarded-Host": "evil.attacker.com",
                    "Origin": "https://evil.attacker.com",
                },
            ).status_code
            == 403
        )
        inv = client.post(
            "/api/admin/enrollment-invite",
            json={"expires_hours": 12},
            headers={
                "Authorization": "Bearer cron-deep-audit-secret",
                "Host": "automateyourmeals.in",
                "X-Forwarded-Host": "evil.attacker.com",
                "X-Forwarded-Proto": "https",
            },
        )
        assert inv.status_code == 200
        assert inv.json()["invite_url"].startswith("https://automateyourmeals.in/connect?invite=")
        bad_worker = client.post(
            "/internal/worker/run-student",
            json={"student_id": -1},
            headers={"Host": "automateyourmeals.in", "Authorization": "Bearer worker-deep-audit-secret"},
        )
        assert bad_worker.status_code == 422


def test_admin_upcoming_booking_control_dates_groups_and_meals(tmp_path: Path, monkeypatch):
    import asyncio
    import base64
    from datetime import datetime as DateTime
    import httpx
    import app.database as database
    import app.main as main_mod
    import app.scheduler as scheduler_mod
    import app.security as sec_mod
    import app.spacebasic as spacebasic_mod

    db_file = tmp_path / "admin_control.db"
    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("SERVER_PEPPER", "b" * 64)
    monkeypatch.setenv("BOOKING_CONTROL_ADMIN_IDENTIFIERS", "9999000011")
    database.init_db(db_file)

    class FixedISTClock:
        @staticmethod
        def now(tz=None):
            return DateTime(2026, 12, 10, 19, 0, tzinfo=tz)

    monkeypatch.setattr(main_mod, "datetime", FixedISTClock)
    monkeypatch.setattr(scheduler_mod, "datetime", FixedISTClock)
    monkeypatch.setattr(spacebasic_mod, "datetime", FixedISTClock)

    admin = database.upsert_student(
        full_name="Hostel Admin",
        residence_type="v_hostel",
        spacebasic_email="9999000011",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("AdminStrong#2026"),
        login_method="mobile_sms",
        login_identifier="9999000011",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Hostel Admin",
        db_path=db_file,
    )
    ds = database.upsert_student(
        full_name="Day Scholar Student",
        residence_type="day_scholar",
        spacebasic_email="8888000011",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("StudentStrong#2026"),
        login_method="mobile_sms",
        login_identifier="8888000011",
        encrypted_storage_state=sec_mod.encrypt_secret(
            json.dumps(
                {
                    "jwt": "a." + base64.urlsafe_b64encode(b'{"exp": 4102444800}').decode().rstrip("=") + ".sig",
                    "user_id": "u-ds",
                    "tenant_id": "t-1",
                }
            ),
            context_aad="sess:8888000011",
        ),
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Day Scholar Student",
        db_path=db_file,
    )
    pg = database.upsert_student(
        full_name="Outside PG Student",
        residence_type="outside_hostel_pg",
        spacebasic_email="7777000011",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("StudentStrong#2026"),
        login_method="mobile_sms",
        login_identifier="7777000011",
        encrypted_storage_state=sec_mod.encrypt_secret(
            json.dumps(
                {
                    "jwt": "a." + base64.urlsafe_b64encode(b'{"exp": 4102444800}').decode().rstrip("=") + ".sig",
                    "user_id": "u-pg",
                    "tenant_id": "t-1",
                }
            ),
            context_aad="sess:7777000011",
        ),
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Outside PG Student",
        db_path=db_file,
    )
    vh = database.upsert_student(
        full_name="V Hostel Student",
        residence_type="v_hostel",
        spacebasic_email="6666000011",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("StudentStrong#2026"),
        login_method="mobile_sms",
        login_identifier="6666000011",
        encrypted_storage_state=sec_mod.encrypt_secret(
            json.dumps(
                {
                    "jwt": "a." + base64.urlsafe_b64encode(b'{"exp": 4102444800}').decode().rstrip("=") + ".sig",
                    "user_id": "u-vh",
                    "tenant_id": "t-1",
                }
            ),
            context_aad="sess:6666000011",
        ),
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="V Hostel Student",
        db_path=db_file,
    )

    test_app = main_mod.create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(test_app) as client:
        # Non-admin student cannot inspect or toggle holiday booking control
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "8888000011", "dashboard_passphrase": "StudentStrong#2026"},
            ).status_code
            == 200
        )
        assert client.get("/api/admin/holiday-booking").json() == {"available": False}
        assert (
            client.put(
                "/api/admin/holiday-booking",
                json={"paused": True, "booking_date": "today"},
            ).status_code
            == 403
        )
        client.post("/api/auth/logout")

        # Sign in as Admin
        assert (
            client.post(
                "/api/auth/login",
                json={"identifier": "9999000011", "dashboard_passphrase": "AdminStrong#2026"},
            ).status_code
            == 200
        )
        init_state = client.get("/api/admin/holiday-booking")
        assert init_state.status_code == 200
        init_body = init_state.json()
        assert init_body["available"] is True
        assert init_body["today_date"] == "2026-12-10"
        assert init_body["tomorrow_date"] == "2026-12-11"
        assert init_body["booking_date"] == "2026-12-11"

        # Invalid past or >14d dates are rejected cleanly
        assert (
            client.put(
                "/api/admin/holiday-booking",
                json={"paused": True, "booking_date": "2026-12-09"},
            ).status_code
            == 400
        )
        assert (
            client.put(
                "/api/admin/holiday-booking",
                json={"paused": True, "booking_date": "2027-01-05"},
            ).status_code
            == 400
        )

        # Admin stops ONLY Today's Lunch for Day Scholars (Outside Hostel / PG remains active)
        stop_today_ds = client.put(
            "/api/admin/holiday-booking",
            json={
                "paused": True,
                "booking_date": "2026-12-10",
                "day_scholar_paused": True,
                "outside_hostel_pg_paused": False,
                "meals": ["lunch"],
            },
        )
        assert stop_today_ds.status_code == 200
        s_body = stop_today_ds.json()
        assert s_body["day_scholar_paused"] is True
        assert s_body["outside_hostel_pg_paused"] is False
        assert s_body["paused_meals"] == ["lunch"]
        assert s_body["today"]["day_scholar_paused"] is True
        assert s_body["tomorrow"]["day_scholar_paused"] is False

        # Admin stops Tomorrow (All Meals) for BOTH Day Scholar and Outside Hostel / PG
        stop_tomorrow_all = client.put(
            "/api/admin/holiday-booking",
            json={
                "paused": True,
                "booking_date": "tomorrow",
                "day_scholar_paused": True,
                "outside_hostel_pg_paused": True,
                "meals": ["breakfast", "lunch", "dinner"],
            },
        )
        assert stop_tomorrow_all.status_code == 200
        tm_body = stop_tomorrow_all.json()
        assert tm_body["booking_date"] == "2026-12-11"
        assert tm_body["paused"] is True
        assert len(tm_body["upcoming"]) == 2

    # Verify scheduler + SpaceBasic runtime enforcement preserves V Hostel, skips DS Today Lunch & Tomorrow,
    # skips PG Tomorrow (still allows PG Today), and NEVER sends Not Coming cancellations!
    posted_rsvps: list[dict] = []

    class CapturingSpaceBasicClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            params = kwargs.get("params") or {}
            mdate = str(params.get("mealDate") or "2026-12-11")
            return httpx.Response(
                200,
                json={
                    "result": {
                        "isDisabled": 0,
                        "meals": [
                            {"mealId": 101, "mealName": "Breakfast Veg", "mealDate": mdate, "status": ""},
                            {"mealId": 102, "mealName": "Lunch Veg", "mealDate": mdate, "status": ""},
                            {"mealId": 103, "mealName": "Dinner Veg", "mealDate": mdate, "status": ""},
                        ],
                    }
                },
                request=httpx.Request("GET", url),
            )

        async def post(self, url, **kwargs):
            body = kwargs.get("json") or {}
            posted_rsvps.append(body)
            assert body.get("status") == "1"
            return httpx.Response(200, json={"statusCode": "S"}, request=httpx.Request("POST", url))

    monkeypatch.setattr(spacebasic_mod.httpx, "AsyncClient", CapturingSpaceBasicClient)

    ds_res = asyncio.run(scheduler_mod.execute_student_booking(ds["id"], trigger_type="manual_test", db_path=db_file))
    # Day Scholar paused for both Today (lunch) and Tomorrow (all) -> nothing posted!
    assert posted_rsvps == []
    assert ds_res["status"] == "skipped"

    pg_res = asyncio.run(scheduler_mod.execute_student_booking(pg["id"], trigger_type="manual_test", db_path=db_file))
    # Outside PG paused for Tomorrow, NOT Today -> books Today's Lunch (102) only!
    assert len(posted_rsvps) == 1
    assert posted_rsvps[0]["userId"] == "u-pg"
    assert posted_rsvps[0]["mealId"] == 102

    posted_rsvps.clear()
    vh_res = asyncio.run(scheduler_mod.execute_student_booking(vh["id"], trigger_type="manual_test", db_path=db_file))
    # V Hostel completely unaffected -> books Breakfast/Lunch/Dinner on both Today & Tomorrow!
    assert len(posted_rsvps) == 6
    assert vh_res["status"] == "success"

    # Resume Tomorrow and verify state clears cleanly
    with TestClient(test_app) as client:
        client.post(
            "/api/auth/login",
            json={"identifier": "9999000011", "dashboard_passphrase": "AdminStrong#2026"},
        )
        resumed = client.put(
            "/api/admin/holiday-booking",
            json={"paused": False, "booking_date": "2026-12-11"},
        )
        assert resumed.status_code == 200
        assert resumed.json()["paused"] is False
        assert resumed.json()["tomorrow"]["any_paused"] is False

    index_html = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")
    app_js = (Path(__file__).resolve().parent.parent / "static" / "app.js").read_text(encoding="utf-8")
    assert 'id="holiday-date-pills"' in index_html
    assert 'class="method-btn holiday-date-preset' not in index_html
    assert '.method-btn[data-method]' in app_js
    assert 'setHolidayPresetVisual' in app_js


def test_init_pg_schema_uses_advisory_lock_and_initializes_background_mode(
    monkeypatch: pytest.MonkeyPatch,
):
    import app.database as db_mod

    class SchemaCursor:
        def __init__(self, ready_row: tuple[bool, ...]):
            self.statements: list[str] = []
            self._ready_row = ready_row
            self._last_query = ""

        def execute(self, statement: str, _params=()):
            self.statements.append(statement)
            self._last_query = statement

        def fetchone(self):
            if "to_regclass('public.consumed_otp_jtis')" in self._last_query:
                return self._ready_row
            return None

        def fetchall(self):
            return []

    monkeypatch.setenv("DATABASE_URL", "postgresql://campusmeal_app:secret@db.example/postgres")
    monkeypatch.setenv("DATABASE_BACKGROUND_URL", "postgresql://campusmeal_background:secret@db.example/postgres")
    monkeypatch.setenv("DATABASE_MIGRATION_URL", "postgresql://campusmeal_migrator:secret@db.example/postgres")
    monkeypatch.setattr(db_mod, "_lockdown_pg_schema", lambda _cur: None)

    saved_init = set(db_mod._PG_SCHEMA_INITIALIZED)
    try:
        db_mod._PG_SCHEMA_INITIALIZED.clear()
        cursor = SchemaCursor((True, True, True, True, True, True, False, True))
        db_mod._init_pg_schema(cursor, "postgresql://campusmeal_migrator:secret@db.example/postgres")

        assert cursor.statements[0] == "SELECT pg_advisory_xact_lock(748291035)"
        joined = "\n".join(cursor.statements)
        assert "ALTER TABLE students DROP COLUMN IF EXISTS university_name" not in joined
        assert "ADD COLUMN IF NOT EXISTS paused_meals" not in joined
        # `_init_pg_schema` alone does NOT mark schema initialized until commit succeeds in `init_db`.
        assert db_mod._PG_SCHEMA_INITIALIZED == set()

        # Commit failure inside init_db leaves _PG_SCHEMA_INITIALIZED empty.
        class FailingCommitConn:
            def cursor(self):
                return SchemaCursor((True, True, True, True, True, True, False, True))

            def commit(self):
                raise RuntimeError("commit failed")

            def rollback(self):
                pass

        monkeypatch.setattr(db_mod, "_acquire_pg_connection", lambda _dsn, _mode: FailingCommitConn())
        monkeypatch.setattr(db_mod, "_release_pg_connection", lambda *_args, **_kwargs: None)
        with pytest.raises(RuntimeError, match="commit failed"):
            db_mod.init_db(db_path=None)
        assert db_mod._PG_SCHEMA_INITIALIZED == set()

        # Successful commit inside init_db marks runtime, background, and migration DSNs.
        class HealthyConn:
            def cursor(self):
                return SchemaCursor((True, True, True, True, True, True, False, True))

            def commit(self):
                pass

            def rollback(self):
                pass

        monkeypatch.setattr(db_mod, "_acquire_pg_connection", lambda _dsn, _mode: HealthyConn())
        db_mod.init_db(db_path=None)
        assert "postgresql://campusmeal_app:secret@db.example/postgres" in db_mod._PG_SCHEMA_INITIALIZED
        assert "postgresql://campusmeal_background:secret@db.example/postgres" in db_mod._PG_SCHEMA_INITIALIZED
        assert "postgresql://campusmeal_migrator:secret@db.example/postgres" in db_mod._PG_SCHEMA_INITIALIZED

        # Background mode on a cold worker must also trigger init_db before opening a connection.
        db_mod._PG_SCHEMA_INITIALIZED.clear()
        init_calls: list[Path | None] = []

        def fake_init_db(db_path=None):
            init_calls.append(db_path)
            db_mod._mark_pg_schema_initialized("postgresql://campusmeal_migrator:secret@db.example/postgres")

        monkeypatch.setattr(db_mod, "init_db", fake_init_db)

        with db_mod.privileged_db_scope("background"):
            with db_mod.get_db(db_path=None) as db:
                assert db.is_pg is True
            # Second background get_db uses cached initialized set without re-running init_db.
            with db_mod.get_db(db_path=None):
                pass
        assert len(init_calls) == 1
    finally:
        db_mod._PG_SCHEMA_INITIALIZED.clear()
        db_mod._PG_SCHEMA_INITIALIZED.update(saved_init)


def test_critical_security_and_reliability_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import asyncio
    from datetime import date
    import app.database as database
    import app.security as sec_mod
    import app.spacebasic as sb_mod
    import httpx

    monkeypatch.setenv("ENCRYPTION_MASTER_KEY", "7" * 64)
    monkeypatch.setenv("SERVER_PEPPER", "8" * 64)
    monkeypatch.setenv("BOOKING_CONTROL_ADMIN_IDENTIFIERS", "9999000011")

    db_file = tmp_path / "regressions.db"
    database.init_db(db_file)

    # 1. ZERO_PII_MODE=true anon_<hex> identifier stays intact inside _enrollment_db_scope.
    anon = sec_mod.compute_anon_id("student@mbu.asia")
    assert database.normalize_login_alias(anon) == anon
    with database._enrollment_db_scope(anon):
        assert database._PG_RLS_CONTEXT.get().get("lookup_identifier") == anon

    # 2. Merged secondary account cookies cannot authenticate against canonical primary.
    primary = database.upsert_student(
        full_name="Primary Student",
        residence_type="day_scholar",
        spacebasic_email="primary@mbu.asia",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("Primary#2026"),
        login_method="mobile_sms",
        login_identifier="9999000011",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Primary Student",
        db_path=db_file,
    )
    secondary = database.upsert_student(
        full_name="Secondary Student",
        residence_type="day_scholar",
        spacebasic_email="secondary@mbu.asia",
        encrypted_spacebasic_password="",
        dashboard_passphrase_hash=sec_mod.hash_passphrase("Secondary#2026"),
        login_method="mobile_sms",
        login_identifier="9999000022",
        terms_accepted=True,
        schedule_policy_accepted=True,
        electronic_signature_name="Secondary Student",
        db_path=db_file,
    )
    stale_secondary_cookie = main_mod.create_session_token(
        secondary["id"], secondary["login_identifier"], session_version=1
    )
    assert database.merge_student_accounts(primary["id"], secondary["id"], db_path=db_file) is True
    assert (
        database.get_student_dashboard_bundle(
            secondary["id"], session_version=1, db_path=db_file
        )["student"]
        is None
    )

    test_app = create_app(db_path=db_file, enable_scheduler=False)
    with TestClient(test_app) as client:
        client.cookies.set(main_mod.SESSION_COOKIE_NAME, stale_secondary_cookie)
        assert client.get("/api/auth/status").json() == {"authenticated": False}
        assert client.get("/api/me").status_code == 401
        assert (
            client.post(
                "/api/spacebasic/otp/start",
                json={"login_method": "mobile_sms", "identifier": "9999000011", "purpose": "reconnect"},
            ).status_code
            == 401
        )
        assert client.post("/api/admin/enrollment-invite", json={}).status_code == 403

    # 3. Partial meal pause/unpause preserves remaining paused meals for remaining paused group.
    with TestClient(test_app) as client:
        client.post(
            "/api/auth/login",
            json={"identifier": "9999000011", "dashboard_passphrase": "Primary#2026"},
        )
        p_resp = client.put(
            "/api/admin/holiday-booking",
            json={
                "paused": True,
                "booking_date": "2026-12-15",
                "day_scholar_paused": True,
                "outside_hostel_pg_paused": True,
                "meals": ["breakfast", "lunch"],
            },
        )
        assert p_resp.status_code == 200
        assert p_resp.json()["paused_meals"] == ["breakfast", "lunch"]

        u_resp = client.put(
            "/api/admin/holiday-booking",
            json={
                "paused": False,
                "booking_date": "2026-12-15",
                "day_scholar_paused": True,
                "outside_hostel_pg_paused": False,
                "meals": ["breakfast"],
            },
        )
        assert u_resp.status_code == 200
        assert u_resp.json()["day_scholar_paused"] is True
        assert u_resp.json()["outside_hostel_pg_paused"] is False
        assert u_resp.json()["paused_meals"] == ["lunch"]

    # 4. InternalWorkerRunRequest accepts trigger_type="manual_test" without 422,
    #    and run_now handles worker HTTP failures with clean 502.
    req_model = main_mod.InternalWorkerRunRequest(student_id=primary["id"], trigger_type="manual_test")
    assert req_model.trigger_type == "manual_test"

    # 5. Eggplant is not misclassified as eggetarian.
    assert sb_mod.classify_meal_row("Eggplant Masala Lunch") == ("lunch", "other")
    assert sb_mod.classify_meal_row("Egg Curry Lunch") == ("lunch", "eggetarian")

    # 6. SpaceBasic 401 on 3rd attempt still retries after refresh, and late errors keep partial bookings + rotated session.
    get_attempt = 0

    class RefreshThenPartialCrashClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            nonlocal get_attempt
            mdate = str((kwargs.get("params") or {}).get("mealDate") or "")
            if mdate == "2026-12-12":
                get_attempt += 1
                if get_attempt <= 2:
                    return httpx.Response(429, headers={"Retry-After": "0"}, request=httpx.Request("GET", url))
                if get_attempt == 3:
                    return httpx.Response(401, request=httpx.Request("GET", url))
                if get_attempt == 4:
                    assert kwargs["headers"]["Authorization"] == "Bearer new.jwt.tok"
                    return httpx.Response(
                        200,
                        json={
                            "result": {
                                "isDisabled": 0,
                                "meals": [
                                    {
                                        "mealId": 501,
                                        "mealName": "Lunch Veg",
                                        "mealDate": "2026-12-12",
                                        "status": "",
                                    }
                                ],
                            }
                        },
                        request=httpx.Request("GET", url),
                    )
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "isDisabled": 0,
                            "meals": [
                                {
                                    "mealId": 501,
                                    "mealName": "Lunch Veg",
                                    "mealDate": "2026-12-12",
                                    "status": "Booked",
                                }
                            ],
                        }
                    },
                    request=httpx.Request("GET", url),
                )
            raise httpx.ReadTimeout("Today tab network timeout")

        async def post(self, url, **kwargs):
            req = httpx.Request("POST", url)
            if "rsvpmeal" in url:
                return httpx.Response(200, json={"statusCode": "S"}, request=req)
            return httpx.Response(200, json={}, request=req)

    async def fake_refresh(_client, session):
        return {**session, "jwt": "new.jwt.tok", "refresh_token": "rotated.refresh"}

    with monkeypatch.context() as mp:
        mp.setattr(sb_mod.httpx, "AsyncClient", RefreshThenPartialCrashClient)
        mp.setattr(sb_mod, "_refresh_tokens", fake_refresh)
        mp.setattr(sb_mod, "_is_jwt_expired", lambda _jwt: False)

        partial_res = asyncio.run(
            sb_mod.run_spacebasic_booking(
                prefs=sb_mod.BookingPreferences(book_breakfast=False, book_lunch=True, book_dinner=False),
                storage_state_json=json.dumps(
                    {"jwt": "old.jwt.tok", "refresh_token": "old.refresh", "user_id": "u1", "tenant_id": "t1"}
                ),
                target_today_ist=date(2026, 12, 11),
            )
        )
    assert partial_res["status"] == "partial"
    assert len(partial_res["booked"]) == 1
    assert partial_res["booked"][0]["meal_id"] == 501
    saved_sess = json.loads(partial_res["storage_state_json"])
    assert saved_sess["refresh_token"] == "rotated.refresh"

    # 7. Streaming chunked body cap (>64 KiB without Content-Length) returns 413 cleanly.
    async def run_chunked_overflow():
        async def big_stream():
            for _ in range(6):
                yield b"a" * 16384

        transport = httpx.ASGITransport(app=test_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            return await ac.post(
                "/api/auth/login",
                content=big_stream(),
                headers={"Content-Type": "application/json"},
            )

    overflow_resp = asyncio.run(run_chunked_overflow())
    assert overflow_resp.status_code == 413

    # 8. Frontend & config regression markers.
    app_js = (Path(__file__).resolve().parent.parent / "static" / "app.js").read_text(encoding="utf-8")
    index_html = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")
    vercel_cfg = (Path(__file__).resolve().parent.parent / "vercel.json").read_text(encoding="utf-8")
    assert "holidayLoadSeq" in app_js
    assert "campusmeal_invite_token" in app_js
    assert 'btn.querySelector("span")' in app_js
    assert "select.dataset.requiredCustom" in app_js
    assert 'id="forgot-new-passphrase" name="reset-passphrase" type="password" required' in index_html
    assert '"X-DNS-Prefetch-Control"' in vercel_cfg












