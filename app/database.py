"""Dual-backend database layer: PostgreSQL and SQLite fallback."""

from __future__ import annotations

import json
import os
import queue
import re
import sqlite3
import ssl
import threading
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator, Sequence
from urllib.parse import parse_qs, unquote, urlparse

import pg8000.dbapi

from app.config import DB_PATH, IS_VERCEL, IST
from app.policies import (
    POLICY_GRANDFATHER_CUTOFF,
    SCHEDULE_POLICY_VERSION,
    TERMS_VERSION,
    has_current_policy_acceptance,
    has_grandfathered_policy_access,
    has_booking_policy_authorization,
)
from app.security import (
    blind_signature_proof,
    blind_spacebasic_account,
    compute_anon_id,
    is_zero_pii_mode,
    scrub_sensitive_text,
)


def _now_iso() -> str:
    return datetime.now(IST).isoformat(timespec="seconds")


def get_postgres_dsn() -> str:
    return (
        os.environ.get("DATABASE_APP_URL", "").strip()
        or os.environ.get("DATABASE_URL", "").strip()
        or os.environ.get("POSTGRES_URL", "").strip()
        or os.environ.get("POSTGRES_PRISMA_URL", "").strip()
    )


_PG_ACCESS_MODE: ContextVar[str] = ContextVar("pg_access_mode", default="runtime")
_PG_RLS_CONTEXT: ContextVar[dict[str, str]] = ContextVar(
    "pg_rls_context", default={}
)


@contextmanager
def _pg_context(mode: str | None = None, **settings: str) -> Iterator[None]:
    mode_token = _PG_ACCESS_MODE.set(mode) if mode is not None else None
    context = dict(_PG_RLS_CONTEXT.get())
    context.update(settings)
    context_token = _PG_RLS_CONTEXT.set(context)
    try:
        yield
    finally:
        _PG_RLS_CONTEXT.reset(context_token)
        if mode_token is not None:
            _PG_ACCESS_MODE.reset(mode_token)


def student_db_scope(student_id: int):
    return _pg_context(student_id=str(int(student_id)))


def _lookup_db_scope(identifier: str | Sequence[str]):
    raw_identifiers = [identifier] if isinstance(identifier, str) else identifier
    identifiers: list[str] = []
    for value in raw_identifiers:
        for candidate in (normalize_login_alias(value), value.strip().lower()):
            if candidate and candidate not in identifiers:
                identifiers.append(candidate)
    lookup_identifier = identifiers[0] if identifiers else ""
    return _pg_context(
        lookup_identifier=lookup_identifier,
        lookup_identifiers=json.dumps(identifiers),
    )


def _enrollment_db_scope(identifier: str):
    normalized = normalize_login_alias(identifier)
    return _pg_context(
        lookup_identifier=normalized,
        lookup_identifiers=json.dumps([normalized]),
        operation="enroll",
    )


def _account_merge_db_scope(primary_id: int, secondary_id: int):
    ids = ",".join(str(int(value)) for value in {primary_id, secondary_id})
    return _pg_context(merge_student_ids=ids)


def _spacebasic_identity_scope(user_id: str, tenant_id: str):
    return _pg_context(spacebasic_user_id=str(user_id), spacebasic_tenant_id=str(tenant_id))


def _otp_jti_db_scope():
    return _pg_context(operation="consume_otp")


def privileged_db_scope(kind: str = "background"):
    if kind not in {"migration", "background"}:
        raise ValueError("Unsupported privileged database access mode.")
    return _pg_context(mode=kind)


def _postgres_dsn_for_mode(mode: str) -> str:
    runtime_dsn = get_postgres_dsn()
    if mode == "runtime":
        return runtime_dsn
    if not runtime_dsn:
        return ""
    env_name = {
        "migration": "DATABASE_MIGRATION_URL",
        "background": "DATABASE_BACKGROUND_URL",
    }.get(mode)
    dsn = os.environ.get(env_name or "", "").strip()
    if not dsn:
        raise RuntimeError(
            f"{env_name} is required when PostgreSQL is configured."
        )
    if dsn == runtime_dsn:
        raise RuntimeError(
            f"{env_name} must use a distinct PostgreSQL role from the application runtime."
        )
    return dsn


def _configured_role_name(env_name: str, default: str) -> str:
    role = os.environ.get(env_name, default).strip()
    if not role or not role.replace("_", "").isalnum():
        raise RuntimeError(f"{env_name} must be a simple PostgreSQL role name.")
    return role


def _configured_database_roles() -> dict[str, str]:
    roles = {
        "runtime": _configured_role_name("DATABASE_APP_ROLE", "campusmeal_app"),
        "migration": _configured_role_name(
            "DATABASE_MIGRATION_ROLE", "campusmeal_migrator"
        ),
        "background": _configured_role_name(
            "DATABASE_BACKGROUND_ROLE", "campusmeal_background"
        ),
    }
    if len(set(roles.values())) != len(roles):
        raise RuntimeError("Application, migration, and background PostgreSQL roles must be distinct.")
    return roles


def database_backend_kind(db_path: Path | None = None) -> str:
    if db_path is not None:
        return "sqlite"
    if get_postgres_dsn():
        return "postgres"
    return "sqlite-ephemeral" if IS_VERCEL else "sqlite"


def _connect_postgres(dsn: str, mode: str = "runtime"):
    roles = _configured_database_roles()
    parsed = urlparse(dsn)
    user = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    database = (parsed.path or "/postgres").lstrip("/") or "postgres"
    qs = parse_qs(parsed.query)
    sslmode = (qs.get("sslmode") or [""])[0].lower()
    if sslmode == "disable" and host not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("TLS cannot be disabled for remote PostgreSQL connections.")

    ssl_context = None
    if sslmode != "disable" and host not in ("localhost", "127.0.0.1", "::1"):
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

    conn = pg8000.dbapi.connect(
        user=user,
        password=password,
        host=host,
        port=port,
        database=database,
        ssl_context=ssl_context,
        timeout=15,
    )
    cur = conn.cursor()
    cur.execute("SET statement_timeout = 10000")
    cur.execute(
        """
        SELECT current_user, session_user, r.rolsuper, r.rolbypassrls,
               (SELECT COUNT(*) FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relname IN (
                      'students', 'booking_runs', 'student_login_aliases',
                      'booking_locks', 'consumed_otp_jtis', 'booking_date_overrides'
                  )
                  AND c.relowner = r.oid),
               (SELECT COUNT(*) FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relname IN (
                      'students', 'booking_runs', 'student_login_aliases',
                      'booking_locks', 'consumed_otp_jtis', 'booking_date_overrides'
                  )
                  AND c.relrowsecurity AND c.relforcerowsecurity)
               ,
               EXISTS (
                   SELECT 1 FROM pg_roles elevated
                   WHERE elevated.oid != r.oid
                     AND (elevated.rolsuper OR elevated.rolbypassrls)
                     AND pg_has_role(r.oid, elevated.oid, 'MEMBER')
               ),
               EXISTS (
                   SELECT 1
                   FROM pg_class c
                   JOIN pg_namespace n ON n.oid = c.relnamespace
                   JOIN pg_roles owner_role ON owner_role.oid = c.relowner
                   WHERE n.nspname = 'public'
                     AND c.relname IN (
                         'students', 'booking_runs', 'student_login_aliases',
                         'booking_locks', 'consumed_otp_jtis', 'booking_date_overrides'
                     )
                     AND owner_role.oid != r.oid
                     AND pg_has_role(r.oid, owner_role.oid, 'MEMBER')
               )
        FROM pg_roles r
        WHERE r.rolname = current_user
        """,
    )
    role_row = cur.fetchone()
    if role_row is None or role_row[0] != role_row[1]:
        conn.close()
        raise RuntimeError("PostgreSQL connections must authenticate directly as the configured role.")
    if mode == "runtime":
        expected = roles["runtime"]
        if (
            role_row[0] != expected
            or role_row[2]
            or role_row[3]
            or role_row[4] != 0
            or role_row[5] != 6
            or role_row[6]
            or role_row[7]
        ):
            conn.close()
            raise RuntimeError(
                "PostgreSQL application role must be the configured non-owner, "
                "NOBYPASSRLS role, with no membership in privileged/table-owner roles "
                "and FORCE RLS enabled on all application tables."
            )
    elif mode == "migration":
        expected = roles["migration"]
        if (
            role_row[0] != expected
            or role_row[2]
            or not role_row[3]
            or role_row[6]
            or role_row[7]
        ):
            conn.close()
            raise RuntimeError(
                "PostgreSQL migration role must be the configured direct-login, "
                "non-superuser BYPASSRLS role without membership in other elevated roles."
            )
    elif mode == "background":
        expected = roles["background"]
        if (
            role_row[0] != expected
            or role_row[2]
            or not role_row[3]
            or role_row[4] != 0
            or role_row[6]
            or role_row[7]
        ):
            conn.close()
            raise RuntimeError(
                "PostgreSQL background role must be the configured direct-login, "
                "non-owner, non-superuser BYPASSRLS role without membership in other elevated roles."
            )
    cur.close()
    conn.commit()
    return conn


class _DbSession:
    """Thin adapter normalizing SQLite (?) and PostgreSQL (%s) queries."""

    def __init__(self, conn: Any, is_pg: bool) -> None:
        self.conn = conn
        self.is_pg = is_pg

    def _sql(self, query: str) -> str:
        return query.replace("?", "%s") if self.is_pg else query

    def fetchone(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        cur = self.conn.cursor()
        cur.execute(self._sql(query), tuple(params))
        row = cur.fetchone()
        if row is None:
            return None
        if self.is_pg:
            cols = [desc[0] for desc in cur.description]
            return dict(zip(cols, row))
        return dict(row)

    def fetchall(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        cur = self.conn.cursor()
        cur.execute(self._sql(query), tuple(params))
        rows = cur.fetchall()
        if self.is_pg:
            cols = [desc[0] for desc in cur.description]
            return [dict(zip(cols, r)) for r in rows]
        return [dict(r) for r in rows]

    def execute(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
        cur = self.conn.cursor()
        cur.execute(self._sql(query), tuple(params))
        return cur.rowcount

    def insert_returning_id(self, query: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
        cur = self.conn.cursor()
        if self.is_pg:
            cur.execute(self._sql(query) + " RETURNING id", tuple(params))
            return int(cur.fetchone()[0])
        cur.execute(query, tuple(params))
        return int(cur.lastrowid)


_PG_POOLS: dict[tuple[str, str], queue.LifoQueue[Any]] = {}
_PG_POOLS_LOCK = threading.Lock()
_PG_INIT_LOCK = threading.Lock()
_PG_SCHEMA_INITIALIZED: set[str] = set()
_PG_INIT_LOCAL = threading.local()


def _get_pg_pool(dsn: str, mode: str) -> queue.LifoQueue[Any]:
    with _PG_POOLS_LOCK:
        key = (dsn, mode)
        pool = _PG_POOLS.get(key)
        if pool is None:
            pool = queue.LifoQueue(maxsize=4)
            _PG_POOLS[key] = pool
        return pool


def _acquire_pg_connection(dsn: str, mode: str):
    pool = _get_pg_pool(dsn, mode)
    while True:
        try:
            conn = pool.get_nowait()
        except queue.Empty:
            return _connect_postgres(dsn, mode)
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.close()
            conn.commit()
            return conn
        except Exception:
            try:
                conn.close()
            except Exception:
                pass


def _release_pg_connection(
    dsn: str, mode: str, conn: Any, *, broken: bool = False
) -> None:
    if broken:
        try:
            conn.close()
        except Exception:
            pass
        return
    try:
        conn.rollback()
        _get_pg_pool(dsn, mode).put_nowait(conn)
    except Exception:
        try:
            conn.close()
        except Exception:
            pass


@contextmanager
def get_db(db_path: Path | None = None) -> Iterator[_DbSession]:
    mode = _PG_ACCESS_MODE.get()
    dsn = "" if db_path is not None else _postgres_dsn_for_mode(mode)
    if dsn:
        if mode in ("runtime", "background") and dsn not in _PG_SCHEMA_INITIALIZED and not getattr(_PG_INIT_LOCAL, "active", False):
            init_db(db_path=None)
        conn = _acquire_pg_connection(dsn, mode)
        broken = False
        try:
            if mode == "runtime":
                cur = conn.cursor()
                for setting in (
                    "student_id",
                    "lookup_identifier",
                    "lookup_identifiers",
                    "operation",
                    "merge_student_ids",
                    "spacebasic_user_id",
                    "spacebasic_tenant_id",
                ):
                    cur.execute(
                        "SELECT set_config(%s, %s, true)",
                        (f"app.{setting}", _PG_RLS_CONTEXT.get().get(setting, "")),
                    )
                cur.close()
            yield _DbSession(conn, is_pg=True)
            conn.commit()
        except Exception as exc:
            broken = isinstance(exc, (OSError, pg8000.dbapi.InterfaceError))
            if not broken:
                try:
                    conn.rollback()
                except Exception:
                    broken = True
            raise
        finally:
            _release_pg_connection(dsn, mode, conn, broken=broken)
        return

    path = db_path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute("PRAGMA secure_delete=ON;")
    if os.name == "posix":
        # SQLite contains account identifiers and encrypted credentials.
        # Restrict newly-created/previously permissive database files to owner access.
        os.chmod(path, 0o600)
    try:
        yield _DbSession(conn, is_pg=False)
        conn.commit()
    finally:
        conn.close()


def _ensure_sqlite_column(
    conn: sqlite3.Connection, table: str, column: str, definition: str
) -> None:
    cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _lockdown_pg_schema(cur: Any) -> None:
    app_tables = (
        "students",
        "booking_runs",
        "student_login_aliases",
        "booking_locks",
        "consumed_otp_jtis",
        "booking_date_overrides",
    )
    for table in app_tables:
        cur.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        cur.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    cur.execute(
        "SELECT tablename, policyname FROM pg_policies "
        "WHERE schemaname = 'public' AND tablename IN "
        "('students', 'booking_runs', 'student_login_aliases', "
        "'booking_locks', 'consumed_otp_jtis', 'booking_date_overrides')"
    )
    for table_name, policy_name in cur.fetchall():
        if table_name not in app_tables:
            continue
        quoted_policy = '"' + str(policy_name).replace('"', '""') + '"'
        quoted_table = '"' + str(table_name).replace('"', '""') + '"'
        cur.execute(
            f"DROP POLICY IF EXISTS {quoted_policy} ON {quoted_table}"
        )
    cur.execute(
        "REVOKE ALL ON TABLE students, booking_runs, student_login_aliases, "
        "booking_locks, consumed_otp_jtis, booking_date_overrides, rate_limit_buckets FROM PUBLIC"
    )
    cur.execute(
        "REVOKE ALL ON SEQUENCE public.students_id_seq, "
        "public.booking_runs_id_seq FROM PUBLIC"
    )
    cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    cur.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC"
    )
    cur.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC"
    )
    cur.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC"
    )
    role = _configured_role_name("DATABASE_APP_ROLE", "campusmeal_app")
    role_sql = f'"{role}"'
    background_role = _configured_role_name(
        "DATABASE_BACKGROUND_ROLE", "campusmeal_background"
    )
    background_role_sql = f'"{background_role}"'
    lookup_identifiers_sql = """
        SELECT jsonb_array_elements_text(
            COALESCE(
                NULLIF(current_setting('app.lookup_identifiers', true), ''),
                '[]'
            )::JSONB
        )
    """
    cur.execute(f"GRANT USAGE ON SCHEMA public TO {role_sql}")
    cur.execute(f"GRANT USAGE ON SCHEMA public TO {background_role_sql}")
    cur.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON "
        "students, booking_runs, student_login_aliases, booking_locks, "
        f"consumed_otp_jtis TO {role_sql}"
    )
    cur.execute(
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON rate_limit_buckets TO {role_sql}"
    )
    cur.execute(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON "
        "students, booking_runs, student_login_aliases, booking_locks, "
        f"consumed_otp_jtis, booking_date_overrides TO {background_role_sql}"
    )
    cur.execute(
        "GRANT USAGE, SELECT ON SEQUENCE public.students_id_seq, "
        "public.booking_runs_id_seq TO " + role_sql
    )
    cur.execute(
        "GRANT USAGE, SELECT ON SEQUENCE public.students_id_seq, "
        "public.booking_runs_id_seq TO " + background_role_sql
    )
    policies = {
        "students": (
            ("students_tenant_select", "SELECT", f"""
                id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
                OR lower(login_identifier) IN ({lookup_identifiers_sql})
                OR lower(spacebasic_email) IN ({lookup_identifiers_sql})
                OR EXISTS (
                    SELECT 1 FROM student_login_aliases a
                    WHERE a.student_id = students.id
                      AND lower(a.identifier) IN ({lookup_identifiers_sql})
                )
                OR (
                    spacebasic_user_id = NULLIF(
                        current_setting('app.spacebasic_user_id', true), ''
                    )
                    AND spacebasic_tenant_id = NULLIF(
                        current_setting('app.spacebasic_tenant_id', true), ''
                    )
                )
            """, None),
            ("students_enrollment_insert", "INSERT", None, """
                current_setting('app.operation', true) = 'enroll'
                AND lower(login_identifier) = NULLIF(
                    current_setting('app.lookup_identifier', true), ''
                )
            """),
            ("students_tenant_update", "UPDATE", """
                id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """, """
                id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """),
            ("students_tenant_delete", "DELETE",
             """
             id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
             OR merged_into_student_id = NULLIF(
                 current_setting('app.student_id', true), ''
             )::INTEGER
             """, None),
        ),
        "student_login_aliases": (
            ("aliases_tenant_select", "SELECT", f"""
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
                OR lower(identifier) IN ({lookup_identifiers_sql})
            """, None),
            ("aliases_scoped_insert", "INSERT", None, """
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """),
            ("aliases_tenant_update", "UPDATE", """
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """, """
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """),
            ("aliases_tenant_delete", "DELETE", """
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """, None),
        ),
        "booking_runs": (
            ("booking_runs_tenant_all", "ALL", """
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """, """
                student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER
                OR student_id = ANY(string_to_array(
                    NULLIF(current_setting('app.merge_student_ids', true), ''), ','
                )::INTEGER[])
            """),
        ),
        "booking_locks": (
            ("booking_locks_tenant_all", "ALL",
             "student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER",
             "student_id = NULLIF(current_setting('app.student_id', true), '')::INTEGER"),
        ),
        "consumed_otp_jtis": (
            ("otp_jti_consume_only", "ALL",
             "current_setting('app.operation', true) = 'consume_otp'",
             "current_setting('app.operation', true) = 'consume_otp'"),
        ),
    }
    for table, table_policies in policies.items():
        for policy_name, command, using_expression, check_expression in table_policies:
            cur.execute(f"DROP POLICY IF EXISTS {policy_name} ON {table}")
            statement = (
                f"CREATE POLICY {policy_name} ON {table} FOR {command} TO {role_sql}"
            )
            if using_expression is not None:
                statement += f" USING ({using_expression})"
            if check_expression is not None:
                statement += f" WITH CHECK ({check_expression})"
            cur.execute(statement)
    cur.execute(
        """
        CREATE OR REPLACE FUNCTION public.campusmeal_platform_stats()
        RETURNS TABLE (
            total_students BIGINT,
            active_students BIGINT,
            total_runs BIGINT,
            successful_runs BIGINT
        )
        LANGUAGE SQL
        SECURITY DEFINER
        SET search_path = pg_catalog, public
        AS $stats$
            SELECT
                (SELECT COUNT(*) FROM public.students
                 WHERE merged_into_student_id IS NULL),
                (SELECT COUNT(*) FROM public.students
                 WHERE is_active = 1 AND merged_into_student_id IS NULL),
                (SELECT COUNT(*) FROM public.booking_runs),
                (SELECT COUNT(*) FROM public.booking_runs WHERE status = 'success')
        $stats$
        """
    )
    migration_role = _configured_role_name(
        "DATABASE_MIGRATION_ROLE", "campusmeal_migrator"
    )
    cur.execute(
        "ALTER FUNCTION public.campusmeal_platform_stats() OWNER TO "
        f'"{migration_role}"'
    )
    cur.execute(
        "REVOKE ALL ON FUNCTION public.campusmeal_platform_stats() FROM PUBLIC"
    )
    cur.execute(
        "GRANT EXECUTE ON FUNCTION public.campusmeal_platform_stats() TO "
        + role_sql
    )


def _mark_pg_schema_initialized(dsn: str) -> None:
    if dsn:
        _PG_SCHEMA_INITIALIZED.add(dsn)
    runtime_dsn = get_postgres_dsn()
    if runtime_dsn:
        _PG_SCHEMA_INITIALIZED.add(runtime_dsn)
    background_dsn = os.environ.get("DATABASE_BACKGROUND_URL", "").strip()
    if background_dsn:
        _PG_SCHEMA_INITIALIZED.add(background_dsn)


def _init_pg_schema(cur: Any, dsn: str) -> None:
    # Serialize concurrent serverless cold-start DDL/policy checks so they never
    # acquire conflicting AccessExclusiveLock / RowExclusiveLock orders (40P01).
    cur.execute("SELECT pg_advisory_xact_lock(748291035)")
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS rate_limit_buckets (
            bucket_key TEXT PRIMARY KEY,
            window_started_at DOUBLE PRECISION NOT NULL,
            hits INTEGER NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS booking_date_overrides (
            booking_date TEXT PRIMARY KEY,
            day_scholar_paused INTEGER NOT NULL DEFAULT 0,
            outside_hostel_pg_paused INTEGER NOT NULL DEFAULT 0,
            paused_meals TEXT NOT NULL DEFAULT 'all',
            updated_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_window "
        "ON rate_limit_buckets(window_started_at)"
    )
    cur.execute(
        """
        SELECT
            to_regclass('public.consumed_otp_jtis') IS NOT NULL,
            to_regclass('public.idx_consumed_otp_jtis_exp') IS NOT NULL,
            EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'students'
                  AND column_name = 'spacebasic_user_id'
            ),
            EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'students'
                  AND column_name = 'residence_type'
            ),
            (
                SELECT COUNT(*) = 7
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'students'
                  AND column_name IN (
                      'terms_accepted_at',
                      'terms_version',
                      'schedule_policy_accepted_at',
                      'schedule_policy_version',
                      'electronic_signature_name',
                      'grandfathered_terms_version',
                      'grandfathered_schedule_policy_version'
                  )
            ),
            COALESCE(
                (
                    SELECT COUNT(*) = 6 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity)
                    FROM pg_class c
                    WHERE c.oid IN (
                        to_regclass('public.students'),
                        to_regclass('public.booking_runs'),
                        to_regclass('public.student_login_aliases'),
                        to_regclass('public.booking_locks'),
                        to_regclass('public.consumed_otp_jtis'),
                        to_regclass('public.booking_date_overrides')
                    )
                ),
                false
            ),
            EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'students'
                  AND column_name = 'university_name'
            ),
            EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'booking_date_overrides'
                  AND column_name = 'paused_meals'
            )
        """
    )
    ready_row = cur.fetchone()
    has_university_name = bool(ready_row[6]) if ready_row and len(ready_row) > 6 else True
    has_paused_meals = bool(ready_row[7]) if ready_row and len(ready_row) > 7 else False
    if ready_row and all(bool(col) for col in ready_row[:6]):
        cur.execute(
            """
            UPDATE students
            SET grandfathered_terms_version = %s,
                grandfathered_schedule_policy_version = %s
            WHERE COALESCE(terms_accepted_at, '') = ''
              AND COALESCE(schedule_policy_accepted_at, '') = ''
              AND COALESCE(consent_accepted_at, '') != ''
              AND created_at < %s
              AND COALESCE(grandfathered_terms_version, '') = ''
            """,
            (TERMS_VERSION, SCHEDULE_POLICY_VERSION, POLICY_GRANDFATHER_CUTOFF),
        )
        cur.execute(
            "UPDATE students SET encrypted_spacebasic_password = '' WHERE encrypted_spacebasic_password != ''"
        )
        if has_university_name:
            cur.execute("ALTER TABLE students DROP COLUMN IF EXISTS university_name")
        if not has_paused_meals:
            cur.execute(
                "ALTER TABLE booking_date_overrides "
                "ADD COLUMN IF NOT EXISTS paused_meals TEXT NOT NULL DEFAULT 'all'"
            )
        _lockdown_pg_schema(cur)
        return
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS students (
            id SERIAL PRIMARY KEY,
            full_name TEXT NOT NULL,
            residence_type TEXT NOT NULL DEFAULT '',
            terms_accepted_at TEXT,
            terms_version TEXT NOT NULL DEFAULT '',
            schedule_policy_accepted_at TEXT,
            schedule_policy_version TEXT NOT NULL DEFAULT '',
            electronic_signature_name TEXT NOT NULL DEFAULT '',
            grandfathered_terms_version TEXT NOT NULL DEFAULT '',
            grandfathered_schedule_policy_version TEXT NOT NULL DEFAULT '',
            spacebasic_email TEXT NOT NULL UNIQUE,
            login_method TEXT NOT NULL DEFAULT 'email_password',
            login_identifier TEXT NOT NULL UNIQUE DEFAULT '',
            encrypted_spacebasic_password TEXT NOT NULL DEFAULT '',
            encrypted_storage_state TEXT NOT NULL DEFAULT '',
            connection_status TEXT NOT NULL DEFAULT 'connected',
            session_updated_at TEXT,
            dashboard_passphrase_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            book_breakfast INTEGER NOT NULL DEFAULT 1,
            book_lunch INTEGER NOT NULL DEFAULT 1,
            book_dinner INTEGER NOT NULL DEFAULT 1,
            diet_priority TEXT NOT NULL DEFAULT '["non_veg","eggetarian","veg"]',
            only_if_non_veg_or_egg INTEGER NOT NULL DEFAULT 0,
            verify_enabled INTEGER NOT NULL DEFAULT 1,
            consent_accepted_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_run_at TEXT,
            last_run_status TEXT,
            last_run_summary TEXT,
            merged_into_student_id INTEGER REFERENCES students(id) ON DELETE SET NULL,
            session_version INTEGER NOT NULL DEFAULT 1,
            spacebasic_user_id TEXT NOT NULL DEFAULT '',
            spacebasic_tenant_id TEXT NOT NULL DEFAULT ''
        )
        """
    )
    if has_university_name:
        cur.execute("ALTER TABLE students DROP COLUMN IF EXISTS university_name")
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "merged_into_student_id INTEGER REFERENCES students(id) ON DELETE SET NULL"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "session_version INTEGER NOT NULL DEFAULT 1"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "spacebasic_user_id TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "spacebasic_tenant_id TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "residence_type TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "terms_accepted_at TEXT"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "terms_version TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "schedule_policy_accepted_at TEXT"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "schedule_policy_version TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "electronic_signature_name TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "grandfathered_terms_version TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        "ALTER TABLE students ADD COLUMN IF NOT EXISTS "
        "grandfathered_schedule_policy_version TEXT NOT NULL DEFAULT ''"
    )
    cur.execute(
        """
        UPDATE students
        SET grandfathered_terms_version = %s,
            grandfathered_schedule_policy_version = %s
        WHERE COALESCE(terms_accepted_at, '') = ''
          AND COALESCE(schedule_policy_accepted_at, '') = ''
          AND COALESCE(consent_accepted_at, '') != ''
          AND created_at < %s
          AND COALESCE(grandfathered_terms_version, '') = ''
        """,
        (TERMS_VERSION, SCHEDULE_POLICY_VERSION, POLICY_GRANDFATHER_CUTOFF),
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_students_sb_account "
        "ON students(spacebasic_tenant_id, spacebasic_user_id)"
    )
    try:
        cur.execute("SAVEPOINT sp_sb_uniq")
        cur.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_students_sb_account_uniq "
            "ON students(spacebasic_tenant_id, spacebasic_user_id) "
            "WHERE spacebasic_tenant_id != '' AND spacebasic_user_id != '' "
            "AND merged_into_student_id IS NULL"
        )
        cur.execute("RELEASE SAVEPOINT sp_sb_uniq")
    except Exception:
        cur.execute("ROLLBACK TO SAVEPOINT sp_sb_uniq")
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS booking_runs (
            id SERIAL PRIMARY KEY,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            trigger_type TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL,
            details_json TEXT,
            message TEXT
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_booking_runs_student ON booking_runs(student_id, id DESC)"
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS student_login_aliases (
            identifier TEXT PRIMARY KEY,
            student_id INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_student_login_aliases_student "
        "ON student_login_aliases(student_id)"
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS booking_locks (
            student_id INTEGER PRIMARY KEY REFERENCES students(id) ON DELETE CASCADE,
            lock_token TEXT NOT NULL,
            lease_until DOUBLE PRECISION NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS consumed_otp_jtis (
            jti TEXT PRIMARY KEY,
            expires_at DOUBLE PRECISION NOT NULL
        )
        """
    )
    cur.execute(
        "CREATE INDEX IF NOT EXISTS idx_consumed_otp_jtis_exp ON consumed_otp_jtis(expires_at)"
    )
    cur.execute(
        """
        INSERT INTO student_login_aliases (identifier, student_id, created_at)
        SELECT LOWER(login_identifier), id, created_at FROM students
        WHERE login_identifier != '' ON CONFLICT (identifier) DO NOTHING
        """
    )
    cur.execute(
        """
        INSERT INTO student_login_aliases (identifier, student_id, created_at)
        SELECT LOWER(spacebasic_email), id, created_at FROM students
        WHERE spacebasic_email != '' ON CONFLICT (identifier) DO NOTHING
        """
    )
    _lockdown_pg_schema(cur)
    cur.execute("UPDATE students SET encrypted_spacebasic_password = '' WHERE encrypted_spacebasic_password != ''")


def _init_sqlite_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            residence_type TEXT NOT NULL DEFAULT '',
            terms_accepted_at TEXT,
            terms_version TEXT NOT NULL DEFAULT '',
            schedule_policy_accepted_at TEXT,
            schedule_policy_version TEXT NOT NULL DEFAULT '',
            electronic_signature_name TEXT NOT NULL DEFAULT '',
            grandfathered_terms_version TEXT NOT NULL DEFAULT '',
            grandfathered_schedule_policy_version TEXT NOT NULL DEFAULT '',
            spacebasic_email TEXT NOT NULL UNIQUE,
            login_method TEXT NOT NULL DEFAULT 'email_password',
            login_identifier TEXT NOT NULL DEFAULT '',
            encrypted_spacebasic_password TEXT NOT NULL DEFAULT '',
            encrypted_storage_state TEXT NOT NULL DEFAULT '',
            connection_status TEXT NOT NULL DEFAULT 'connected',
            session_updated_at TEXT,
            dashboard_passphrase_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            book_breakfast INTEGER NOT NULL DEFAULT 1,
            book_lunch INTEGER NOT NULL DEFAULT 1,
            book_dinner INTEGER NOT NULL DEFAULT 1,
            diet_priority TEXT NOT NULL DEFAULT '["non_veg","eggetarian","veg"]',
            only_if_non_veg_or_egg INTEGER NOT NULL DEFAULT 0,
            verify_enabled INTEGER NOT NULL DEFAULT 1,
            consent_accepted_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            last_run_at TEXT,
            last_run_status TEXT,
            last_run_summary TEXT,
            merged_into_student_id INTEGER REFERENCES students(id) ON DELETE SET NULL,
            session_version INTEGER NOT NULL DEFAULT 1,
            spacebasic_user_id TEXT NOT NULL DEFAULT '',
            spacebasic_tenant_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS booking_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            trigger_type TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL,
            details_json TEXT,
            message TEXT,
            FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_booking_runs_student
            ON booking_runs(student_id, id DESC);

        CREATE TABLE IF NOT EXISTS student_login_aliases (
            identifier TEXT PRIMARY KEY,
            student_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_student_login_aliases_student
            ON student_login_aliases(student_id);

        CREATE TABLE IF NOT EXISTS booking_locks (
            student_id INTEGER PRIMARY KEY,
            lock_token TEXT NOT NULL,
            lease_until REAL NOT NULL,
            FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS consumed_otp_jtis (
            jti TEXT PRIMARY KEY,
            expires_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS booking_date_overrides (
            booking_date TEXT PRIMARY KEY,
            day_scholar_paused INTEGER NOT NULL DEFAULT 0,
            outside_hostel_pg_paused INTEGER NOT NULL DEFAULT 0,
            paused_meals TEXT NOT NULL DEFAULT 'all',
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rate_limit_buckets (
            bucket_key TEXT PRIMARY KEY,
            window_started_at REAL NOT NULL,
            hits INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_window
            ON rate_limit_buckets(window_started_at);
        """
    )
    student_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(students)").fetchall()
    }
    if "university_name" in student_columns:
        if sqlite3.sqlite_version_info < (3, 35, 0):
            raise RuntimeError(
                "SQLite 3.35 or newer is required to remove the obsolete university_name column"
            )
        conn.execute("ALTER TABLE students DROP COLUMN university_name")
    _ensure_sqlite_column(conn, "students", "login_method", "TEXT NOT NULL DEFAULT 'email_password'")
    _ensure_sqlite_column(conn, "students", "login_identifier", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "residence_type", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "terms_accepted_at", "TEXT")
    _ensure_sqlite_column(conn, "students", "terms_version", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "schedule_policy_accepted_at", "TEXT")
    _ensure_sqlite_column(conn, "students", "schedule_policy_version", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "electronic_signature_name", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "grandfathered_terms_version", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "grandfathered_schedule_policy_version", "TEXT NOT NULL DEFAULT ''")
    conn.execute(
        """
        UPDATE students
        SET grandfathered_terms_version = ?,
            grandfathered_schedule_policy_version = ?
        WHERE COALESCE(terms_accepted_at, '') = ''
          AND COALESCE(schedule_policy_accepted_at, '') = ''
          AND COALESCE(consent_accepted_at, '') != ''
          AND created_at < ?
          AND COALESCE(grandfathered_terms_version, '') = ''
        """,
        (TERMS_VERSION, SCHEDULE_POLICY_VERSION, POLICY_GRANDFATHER_CUTOFF),
    )
    _ensure_sqlite_column(conn, "students", "encrypted_storage_state", "TEXT NOT NULL DEFAULT ''")
    _ensure_sqlite_column(conn, "students", "connection_status", "TEXT NOT NULL DEFAULT 'connected'")
    _ensure_sqlite_column(conn, "students", "session_updated_at", "TEXT")
    _ensure_sqlite_column(
        conn,
        "students",
        "merged_into_student_id",
        "INTEGER REFERENCES students(id) ON DELETE SET NULL",
    )
    _ensure_sqlite_column(
        conn,
        "students",
        "session_version",
        "INTEGER NOT NULL DEFAULT 1",
    )
    _ensure_sqlite_column(
        conn,
        "students",
        "spacebasic_user_id",
        "TEXT NOT NULL DEFAULT ''",
    )
    _ensure_sqlite_column(
        conn,
        "students",
        "spacebasic_tenant_id",
        "TEXT NOT NULL DEFAULT ''",
    )
    _ensure_sqlite_column(
        conn,
        "booking_date_overrides",
        "paused_meals",
        "TEXT NOT NULL DEFAULT 'all'",
    )
    conn.execute("UPDATE students SET login_identifier = spacebasic_email WHERE login_identifier = ''")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_students_login_identifier ON students(login_identifier)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_students_sb_account ON students(spacebasic_tenant_id, spacebasic_user_id)"
    )
    try:
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_students_sb_account_uniq "
            "ON students(spacebasic_tenant_id, spacebasic_user_id) "
            "WHERE spacebasic_tenant_id != '' AND spacebasic_user_id != '' "
            "AND merged_into_student_id IS NULL"
        )
    except Exception:
        pass
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_consumed_otp_jtis_exp ON consumed_otp_jtis(expires_at)"
    )
    # Additive migration: preserve each existing sign-in identifier as an alias.
    conn.execute(
        """
        INSERT OR IGNORE INTO student_login_aliases (identifier, student_id, created_at)
        SELECT LOWER(login_identifier), id, created_at FROM students
        WHERE login_identifier != ''
        """
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO student_login_aliases (identifier, student_id, created_at)
        SELECT LOWER(spacebasic_email), id, created_at FROM students
        WHERE spacebasic_email != ''
        """
    )
    conn.execute(
        "UPDATE students SET encrypted_spacebasic_password = '' WHERE encrypted_spacebasic_password != ''"
    )


def init_db(db_path: Path | None = None) -> None:
    """Create or migrate tables safely on either PostgreSQL or SQLite."""
    runtime_dsn = "" if db_path is not None else get_postgres_dsn()
    dsn = "" if db_path is not None else _postgres_dsn_for_mode("migration")
    if dsn:
        if dsn in _PG_SCHEMA_INITIALIZED:
            return
        with _PG_INIT_LOCK:
            if dsn in _PG_SCHEMA_INITIALIZED:
                return
            prev_init = getattr(_PG_INIT_LOCAL, "active", False)
            _PG_INIT_LOCAL.active = True
            try:
                with privileged_db_scope("migration"):
                    with get_db(db_path) as db:
                        _init_pg_schema(db.conn.cursor(), dsn)
                _mark_pg_schema_initialized(dsn)
            finally:
                _PG_INIT_LOCAL.active = prev_init
        return

    path = db_path or DB_PATH
    with get_db(db_path) as db:
        _init_sqlite_schema(db.conn)
    
    # Ensure secure file permissions on SQLite database
    if path is not None and path.exists() and os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass  # Best effort


def _row_to_student(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["is_active"] = bool(d["is_active"])
    d["book_breakfast"] = bool(d["book_breakfast"])
    d["book_lunch"] = bool(d["book_lunch"])
    d["book_dinner"] = bool(d["book_dinner"])
    d["only_if_non_veg_or_egg"] = bool(d["only_if_non_veg_or_egg"])
    d["verify_enabled"] = bool(d["verify_enabled"])
    d["has_saved_session"] = bool(d.get("encrypted_storage_state"))
    d["has_saved_password"] = bool(d.get("encrypted_spacebasic_password"))
    d["diet_priority"] = json.loads(d["diet_priority"])
    return d


def public_student_view(student: dict[str, Any]) -> dict[str, Any]:
    """Return student record stripped of sensitive hashes/ciphertexts."""
    view = {
        k: v
        for k, v in student.items()
        if k
        not in (
            "encrypted_spacebasic_password",
            "encrypted_storage_state",
            "dashboard_passphrase_hash",
            "spacebasic_user_id",
            "spacebasic_tenant_id",
            "consent_accepted_at",
            "terms_accepted_at",
            "terms_version",
            "schedule_policy_accepted_at",
            "schedule_policy_version",
            "electronic_signature_name",
            "grandfathered_terms_version",
            "grandfathered_schedule_policy_version",
        )
    }
    if has_grandfathered_policy_access(student):
        view["policy_consent_status"] = "grandfathered"
    elif has_current_policy_acceptance(student):
        view["policy_consent_status"] = "accepted"
    else:
        view["policy_consent_status"] = "required"
    view["policy_acceptance_required"] = not has_booking_policy_authorization(student)
    return view


def _canonical_indian_mobile(identifier: str) -> str:
    val = identifier.strip()
    if "@" in val:
        return ""
    digits = "".join(ch for ch in val if ch.isdigit())
    if len(digits) == 10:
        return digits
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    return ""


def normalize_identifier(login_method: str, identifier: str) -> str:
    val = identifier.strip()
    if login_method.startswith("mobile"):
        canonical = _canonical_indian_mobile(val)
        return canonical or "".join(ch for ch in val if ch.isdigit() or ch == "+")
    return val.lower()


def normalize_login_alias(identifier: str) -> str:
    """Normalize email, blinded anon IDs, and phone aliases consistently."""
    val = identifier.strip()
    low = val.lower()
    if "@" in val:
        return low
    if re.fullmatch(r"anon_[0-9a-f]{16,128}", low):
        return low
    canonical = _canonical_indian_mobile(val)
    return canonical or "".join(ch for ch in val if ch.isdigit() or ch == "+")


def add_student_login_alias(
    student_id: int, identifier: str, db_path: Path | None = None
) -> bool:
    """Attach a verified sign-in identifier, returning false if another account owns it."""
    alias = normalize_login_alias(identifier)
    if not alias:
        return False
    stored_alias = compute_anon_id(alias) if is_zero_pii_mode() else alias
    now = _now_iso()
    with student_db_scope(student_id), _lookup_db_scope(stored_alias), get_db(db_path) as db:
        owner = db.fetchone(
            "SELECT student_id FROM student_login_aliases WHERE identifier = ?", (stored_alias,)
        )
        if owner:
            return int(owner["student_id"]) == student_id
        if db.is_pg:
            db.execute(
                "INSERT INTO student_login_aliases (identifier, student_id, created_at) "
                "VALUES (?, ?, ?) ON CONFLICT (identifier) DO NOTHING",
                (stored_alias, student_id, now),
            )
        else:
            db.execute(
                "INSERT OR IGNORE INTO student_login_aliases (identifier, student_id, created_at) "
                "VALUES (?, ?, ?)",
                (stored_alias, student_id, now),
            )
        owner = db.fetchone(
            "SELECT student_id FROM student_login_aliases WHERE identifier = ?", (stored_alias,)
        )
    return bool(owner and int(owner["student_id"]) == student_id)


def merge_student_accounts(
    primary_student_id: int, secondary_student_id: int, db_path: Path | None = None
) -> bool:
    """Consolidate verified duplicate profiles atomically without merge cycles."""
    if primary_student_id == secondary_student_id:
        return True
    now = _now_iso()
    with _account_merge_db_scope(primary_student_id, secondary_student_id), get_db(db_path) as db:
        if db.is_pg:
            ids = sorted((primary_student_id, secondary_student_id))
            db.fetchall(
                "SELECT id FROM students WHERE id IN (?, ?) ORDER BY id FOR UPDATE",
                (ids[0], ids[1]),
            )
        else:
            if db.conn.in_transaction:
                db.conn.execute("COMMIT")
            db.conn.execute("BEGIN IMMEDIATE")
        primary = db.fetchone(
            "SELECT id, merged_into_student_id FROM students WHERE id = ?",
            (primary_student_id,),
        )
        secondary = db.fetchone(
            "SELECT id, merged_into_student_id FROM students WHERE id = ?",
            (secondary_student_id,),
        )
        if (
            not primary
            or not secondary
            or primary.get("merged_into_student_id")
            or secondary.get("merged_into_student_id")
        ):
            return False
        # Any duplicate alias already owned by the primary remains there; all other
        # aliases from the secondary profile are reassigned without losing its row.
        db.execute(
            """
            UPDATE student_login_aliases AS secondary_alias
            SET student_id = ?
            WHERE secondary_alias.student_id = ?
              AND NOT EXISTS (
                  SELECT 1 FROM student_login_aliases AS primary_alias
                  WHERE primary_alias.identifier = secondary_alias.identifier
                    AND primary_alias.student_id = ?
              )
            """,
            (primary_student_id, secondary_student_id, primary_student_id),
        )
        db.execute(
            "UPDATE booking_runs SET student_id = ? WHERE student_id = ?",
            (primary_student_id, secondary_student_id),
        )
        updated = db.execute(
            """
            UPDATE students
            SET is_active = 0,
                merged_into_student_id = ?,
                session_version = session_version + 1,
                updated_at = ?
            WHERE id = ? AND merged_into_student_id IS NULL
            """,
            (primary_student_id, now, secondary_student_id),
        )
        if updated == 0:
            db.conn.rollback()
            return False
    return True


def list_student_login_aliases(
    student_id: int, db_path: Path | None = None
) -> list[str]:
    with get_db(db_path) as db:
        rows = db.fetchall(
            "SELECT identifier FROM student_login_aliases WHERE student_id = ? "
            "ORDER BY created_at ASC, identifier ASC",
            (student_id,),
        )
    return [str(row["identifier"]) for row in rows]


def upsert_student(
    *,
    full_name: str,
    spacebasic_email: str,
    encrypted_spacebasic_password: str,
    dashboard_passphrase_hash: str,
    residence_type: str = "",
    login_method: str = "email_password",
    login_identifier: str | None = None,
    encrypted_storage_state: str = "",
    connection_status: str = "connected",
    book_breakfast: bool = True,
    book_lunch: bool = True,
    book_dinner: bool = True,
    diet_priority: Sequence[str] | None = None,
    only_if_non_veg_or_egg: bool = False,
    verify_enabled: bool = True,
    spacebasic_user_id: str = "",
    spacebasic_tenant_id: str = "",
    terms_accepted: bool = False,
    schedule_policy_accepted: bool = False,
    electronic_signature_name: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    ident = normalize_identifier(login_method, login_identifier or spacebasic_email)
    email_col = ident if not login_method.startswith("mobile") else (
        spacebasic_email.strip().lower() or ident
    )
    zero_pii = is_zero_pii_mode()
    if zero_pii:
        stored_ident = compute_anon_id(ident)
        stored_email_col = compute_anon_id(email_col)
        stored_full_name = "Protected Student"
        stored_sig = (
            blind_signature_proof(stored_ident, electronic_signature_name)
            if terms_accepted and schedule_policy_accepted
            else ""
        )
        stored_sb_uid, stored_sb_tid = blind_spacebasic_account(
            str(spacebasic_user_id or ""), str(spacebasic_tenant_id or "")
        )
    else:
        stored_ident = ident
        stored_email_col = email_col
        stored_full_name = full_name.strip()
        stored_sig = (
            electronic_signature_name.strip()
            if terms_accepted and schedule_policy_accepted
            else ""
        )
        stored_sb_uid = str(spacebasic_user_id or "")
        stored_sb_tid = str(spacebasic_tenant_id or "")

    now = _now_iso()
    priority_json = json.dumps(diet_priority or ["non_veg", "eggetarian", "veg"])
    session_ts = now if encrypted_storage_state else None
    terms_ts = now if terms_accepted else None
    schedule_ts = now if schedule_policy_accepted else None
    with _enrollment_db_scope(stored_ident), get_db(db_path) as db:
        db.execute(
            """
            INSERT INTO students (
                full_name, residence_type,
                terms_accepted_at, terms_version,
                schedule_policy_accepted_at, schedule_policy_version,
                electronic_signature_name, spacebasic_email,
                login_method, login_identifier,
                encrypted_spacebasic_password, encrypted_storage_state,
                connection_status, session_updated_at,
                dashboard_passphrase_hash,
                is_active, book_breakfast, book_lunch, book_dinner,
                diet_priority, only_if_non_veg_or_egg, verify_enabled,
                consent_accepted_at, created_at, updated_at,
                spacebasic_user_id, spacebasic_tenant_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stored_full_name,
                residence_type,
                terms_ts,
                TERMS_VERSION if terms_accepted else "",
                schedule_ts,
                SCHEDULE_POLICY_VERSION if schedule_policy_accepted else "",
                stored_sig,
                stored_email_col,
                login_method,
                stored_ident,
                "",  # nosec B106 - SpaceBasic passwords are never persisted in the database
                encrypted_storage_state,
                connection_status,
                session_ts,
                dashboard_passphrase_hash,
                int(book_breakfast),
                int(book_lunch),
                int(book_dinner),
                priority_json,
                int(only_if_non_veg_or_egg),
                int(verify_enabled),
                now,
                now,
                now,
                stored_sb_uid,
                stored_sb_tid,
            ),
        )
        enrolled = db.fetchone(
            "SELECT id FROM students WHERE login_identifier = ?", (stored_ident,)
        )
        if not enrolled:
            raise RuntimeError("Enrollment row could not be scoped for login alias creation.")
        if db.is_pg:
            # Bind subsequent alias writes to this new row inside the current
            # transaction. The INSERT policy can then validate ownership
            # without querying students and creating an RLS policy cycle.
            db.fetchone(
                "SELECT set_config('app.student_id', ?, true)",
                (str(enrolled["id"]),),
            )
        alias_targets = (
            {stored_ident, stored_email_col}
            if zero_pii
            else {normalize_login_alias(ident), normalize_login_alias(email_col)}
        )
        for alias in alias_targets - {""}:
            if db.is_pg:
                db.execute(
                    "INSERT INTO student_login_aliases (identifier, student_id, created_at) "
                    "VALUES (?, ?, ?) ON CONFLICT (identifier) DO NOTHING",
                    (alias, enrolled["id"], now),
                )
            else:
                db.execute(
                    "INSERT OR IGNORE INTO student_login_aliases (identifier, student_id, created_at) "
                    "SELECT ?, id, ? FROM students WHERE login_identifier = ?",
                    (alias, now, stored_ident),
                )
        row = db.fetchone("SELECT * FROM students WHERE login_identifier = ?", (stored_ident,))
    return _row_to_student(row)  # type: ignore[return-value]


def accept_student_policies(
    student_id: int,
    *,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Record an existing student's checkbox-only acceptance of current policies."""
    now = _now_iso()
    with get_db(db_path) as db:
        db.execute(
            """
            UPDATE students
            SET terms_accepted_at = ?,
                terms_version = ?,
                schedule_policy_accepted_at = ?,
                schedule_policy_version = ?,
                electronic_signature_name = '',
                grandfathered_terms_version = '',
                grandfathered_schedule_policy_version = '',
                updated_at = ?
            WHERE id = ?
            """,
            (
                now,
                TERMS_VERSION,
                now,
                SCHEDULE_POLICY_VERSION,
                now,
                student_id,
            ),
        )
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def get_student_by_identifier(
    identifier: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    raw = identifier.strip()
    if not raw:
        return None
    low = raw.lower()
    digits_plus = "".join(ch for ch in raw if ch.isdigit() or ch == "+")
    candidates_raw = [normalize_login_alias(raw), low, digits_plus]
    c10 = _canonical_indian_mobile(raw)
    if c10:
        candidates_raw.extend([c10, f"+91{c10}", f"91{c10}", f"0{c10}"])
    candidates = list(dict.fromkeys(c for c in candidates_raw if c))
    if not candidates:
        return None
    blinded = [compute_anon_id(c) for c in candidates if not c.startswith("anon_")]
    lookup_candidates = list(dict.fromkeys(blinded + candidates))
    placeholders = ", ".join("?" for _ in lookup_candidates)
    with _lookup_db_scope(lookup_candidates), get_db(db_path) as db:
        row = db.fetchone(
            f"""
            SELECT students.* FROM student_login_aliases
            JOIN students ON students.id = student_login_aliases.student_id
            WHERE LOWER(student_login_aliases.identifier) IN ({placeholders})
            ORDER BY CASE WHEN students.merged_into_student_id IS NULL THEN 0 ELSE 1 END,
                     students.id ASC
            LIMIT 1
            """,  # nosec B608 - placeholders is fixed '?' list
            tuple(c.lower() for c in lookup_candidates),
        )
        if row is None:
            low_params = tuple(c.lower() for c in lookup_candidates)
            row = db.fetchone(
                f"""
                SELECT * FROM students
                WHERE LOWER(login_identifier) IN ({placeholders})
                   OR LOWER(spacebasic_email) IN ({placeholders})
                ORDER BY CASE WHEN merged_into_student_id IS NULL THEN 0 ELSE 1 END,
                         id ASC
                LIMIT 1
                """,  # nosec B608 - placeholders is fixed '?' list
                low_params + low_params,
            )
        canonical_redirect_id: int | None = None
        if row and row.get("merged_into_student_id"):
            canonical_redirect_id = int(row["merged_into_student_id"])
    if canonical_redirect_id is not None:
        with student_db_scope(canonical_redirect_id), get_db(db_path) as db:
            row = db.fetchone("SELECT * FROM students WHERE id = ?", (canonical_redirect_id,))
    return _row_to_student(row)


def get_student_by_email(email: str, db_path: Path | None = None) -> dict[str, Any] | None:
    return get_student_by_identifier(email, db_path=db_path)


def get_student_by_id(
    student_id: int,
    db_path: Path | None = None,
    *,
    expected_session_version: int | None = None,
) -> dict[str, Any] | None:
    with student_db_scope(student_id), get_db(db_path) as db:
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
        if not row:
            return None
        is_merged = row.get("merged_into_student_id") is not None
        if expected_session_version is not None and (
            int(expected_session_version) != int(row.get("session_version") or 1)
        ):
            return None
        canonical_redirect_id = int(row["merged_into_student_id"]) if is_merged else None
    if canonical_redirect_id is not None:
        with student_db_scope(canonical_redirect_id), get_db(db_path) as db:
            row = db.fetchone("SELECT * FROM students WHERE id = ?", (canonical_redirect_id,))
            if row and expected_session_version is not None and (
                int(expected_session_version) != int(row.get("session_version") or 1)
            ):
                return None
    return _row_to_student(row)


def list_active_students(
    *, verify_only: bool = False, unrun_only: bool = False, db_path: Path | None = None
) -> list[dict[str, Any]]:
    query = "SELECT * FROM students WHERE is_active = 1 AND merged_into_student_id IS NULL"
    if unrun_only:
        query += " AND last_run_at IS NULL"
    elif verify_only:
        query += " AND (verify_enabled = 1 OR last_run_at IS NULL)"
    query += " ORDER BY id ASC"
    with get_db(db_path) as db:
        rows = db.fetchall(query)
    return [_row_to_student(r) for r in rows if r is not None]


_VALID_BOOKING_MEALS = ("breakfast", "lunch", "dinner")


def _parse_paused_meals(raw_val: Any) -> list[str]:
    text = str(raw_val or "all").strip().lower()
    if not text or text == "all":
        return list(_VALID_BOOKING_MEALS)
    tokens = {part.strip() for part in text.split(",") if part.strip()}
    parsed = [meal for meal in _VALID_BOOKING_MEALS if meal in tokens]
    return parsed or list(_VALID_BOOKING_MEALS)


def _normalize_paused_meals(paused_meals: Sequence[str] | None) -> tuple[str, list[str]]:
    if paused_meals is None:
        return "all", list(_VALID_BOOKING_MEALS)
    tokens = {str(item).strip().lower() for item in paused_meals if str(item).strip()}
    if "all" in tokens:
        return "all", list(_VALID_BOOKING_MEALS)
    cleaned = [meal for meal in _VALID_BOOKING_MEALS if meal in tokens]
    if not cleaned:
        return "", []
    if len(cleaned) == len(_VALID_BOOKING_MEALS):
        return "all", list(_VALID_BOOKING_MEALS)
    return ",".join(cleaned), cleaned


def _format_override_row(row: dict[str, Any]) -> dict[str, Any]:
    day_paused = bool(row["day_scholar_paused"])
    outside_paused = bool(row["outside_hostel_pg_paused"])
    paused_meals = (
        _parse_paused_meals(row.get("paused_meals"))
        if (day_paused or outside_paused)
        else []
    )
    return {
        "booking_date": row["booking_date"],
        "day_scholar_paused": day_paused,
        "outside_hostel_pg_paused": outside_paused,
        "paused_meals": paused_meals,
        "updated_at": row["updated_at"],
    }


def get_booking_date_override(
    booking_date: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Read a one-day holiday pause; PostgreSQL access is background-role only."""
    with get_db(db_path) as db:
        row = db.fetchone(
            "SELECT booking_date, day_scholar_paused, outside_hostel_pg_paused, paused_meals, updated_at "
            "FROM booking_date_overrides WHERE booking_date = ?",
            (booking_date,),
        )
    if row is None:
        return None
    return _format_override_row(row)


def list_booking_date_overrides(
    start_date: str, end_date: str, db_path: Path | None = None
) -> list[dict[str, Any]]:
    """List date overrides within an inclusive YYYY-MM-DD range; background-role only."""
    with get_db(db_path) as db:
        rows = db.fetchall(
            "SELECT booking_date, day_scholar_paused, outside_hostel_pg_paused, paused_meals, updated_at "
            "FROM booking_date_overrides WHERE booking_date >= ? AND booking_date <= ? "
            "ORDER BY booking_date ASC",
            (start_date, end_date),
        )
    return [_format_override_row(row) for row in rows]


def set_booking_date_override(
    booking_date: str,
    *,
    day_scholar_paused: bool,
    outside_hostel_pg_paused: bool,
    paused_meals: Sequence[str] | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Persist a one-day pause; PostgreSQL writes require the background role."""
    now = _now_iso()
    meals_db_val, meals_list = _normalize_paused_meals(paused_meals)
    effective_day_paused = bool(day_scholar_paused) and bool(meals_list)
    effective_outside_paused = bool(outside_hostel_pg_paused) and bool(meals_list)
    if not effective_day_paused and not effective_outside_paused:
        meals_db_val = "all"
        meals_list = []
    with get_db(db_path) as db:
        db.execute(
            """
            INSERT INTO booking_date_overrides (
                booking_date, day_scholar_paused, outside_hostel_pg_paused, paused_meals, updated_at
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (booking_date) DO UPDATE SET
                day_scholar_paused = excluded.day_scholar_paused,
                outside_hostel_pg_paused = excluded.outside_hostel_pg_paused,
                paused_meals = excluded.paused_meals,
                updated_at = excluded.updated_at
            """,
            (
                booking_date,
                int(effective_day_paused),
                int(effective_outside_paused),
                meals_db_val or "all",
                now,
            ),
        )
    return {
        "booking_date": booking_date,
        "day_scholar_paused": effective_day_paused,
        "outside_hostel_pg_paused": effective_outside_paused,
        "paused_meals": meals_list,
        "updated_at": now,
    }


def update_student_session(
    student_id: int,
    *,
    encrypted_storage_state: str | None = None,
    connection_status: str | None = None,
    login_method: str | None = None,
    login_identifier: str | None = None,
    encrypted_spacebasic_password: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    now = _now_iso()
    updates: list[str] = ["updated_at = ?"]
    params: list[Any] = [now]

    if encrypted_storage_state is not None:
        updates.extend(["encrypted_storage_state = ?", "session_updated_at = ?"])
        params.extend([encrypted_storage_state, now])
    if connection_status is not None:
        updates.append("connection_status = ?")
        params.append(connection_status)
    if login_method is not None:
        updates.append("login_method = ?")
        params.append(login_method)
    if login_identifier is not None:
        updates.append("login_identifier = ?")
        params.append(login_identifier)
    if encrypted_spacebasic_password is not None:
        updates.append("encrypted_spacebasic_password = ''")

    params.append(student_id)
    with get_db(db_path) as db:
        db.execute(f"UPDATE students SET {', '.join(updates)} WHERE id = ?", params)  # nosec B608 - columns are allowlisted
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def update_student_preferences(
    student_id: int,
    *,
    full_name: str | None = None,
    residence_type: str | None = None,
    is_active: bool | None = None,
    book_breakfast: bool | None = None,
    book_lunch: bool | None = None,
    book_dinner: bool | None = None,
    diet_priority: list[str] | None = None,
    only_if_non_veg_or_egg: bool | None = None,
    verify_enabled: bool | None = None,
    encrypted_spacebasic_password: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    updates: list[str] = ["updated_at = ?"]
    params: list[Any] = [_now_iso()]

    mapping: list[tuple[str, Any]] = [
        ("full_name", None if is_zero_pii_mode() else (full_name.strip() if full_name is not None else None)),
        ("residence_type", residence_type if residence_type is not None else None),
        ("is_active", int(is_active) if is_active is not None else None),
        ("book_breakfast", int(book_breakfast) if book_breakfast is not None else None),
        ("book_lunch", int(book_lunch) if book_lunch is not None else None),
        ("book_dinner", int(book_dinner) if book_dinner is not None else None),
        ("diet_priority", json.dumps(diet_priority) if diet_priority is not None else None),
        ("only_if_non_veg_or_egg", int(only_if_non_veg_or_egg) if only_if_non_veg_or_egg is not None else None),
        ("verify_enabled", int(verify_enabled) if verify_enabled is not None else None),
    ]
    for col, val in mapping:
        if val is not None:
            updates.append(f"{col} = ?")
            params.append(val)

    params.append(student_id)
    with get_db(db_path) as db:
        db.execute(f"UPDATE students SET {', '.join(updates)} WHERE id = ?", params)  # nosec B608 - columns are allowlisted
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def set_student_residence_type_once(
    student_id: int,
    residence_type: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Set a legacy account's unclassified residence once, without allowing changes later."""
    with student_db_scope(student_id), get_db(db_path) as db:
        db.execute(
            "UPDATE students SET residence_type = ?, updated_at = ? "
            "WHERE id = ? AND COALESCE(residence_type, '') = ''",
            (residence_type, _now_iso(), student_id),
        )
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def update_student_residence_type(
    student_id: int,
    residence_type: str,
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Update residence classification after the caller verifies SpaceBasic OTP."""
    with student_db_scope(student_id), get_db(db_path) as db:
        db.execute(
            "UPDATE students SET residence_type = ?, updated_at = ? WHERE id = ?",
            (residence_type, _now_iso(), student_id),
        )
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def delete_student(student_id: int, db_path: Path | None = None) -> bool:
    with student_db_scope(student_id), get_db(db_path) as db:
        student = db.fetchone(
            "SELECT id, merged_into_student_id FROM students WHERE id = ?", (student_id,)
        )
        if not student:
            return False
        canonical_id = int(student.get("merged_into_student_id") or student["id"])
    with student_db_scope(canonical_id), get_db(db_path) as db:
        # Delete archived linked profiles first so ON DELETE SET NULL cannot
        # detach them from the account group before they are wiped as well.
        db.execute(
            "DELETE FROM students WHERE merged_into_student_id = ?", (canonical_id,)
        )
        count = db.execute("DELETE FROM students WHERE id = ?", (canonical_id,))
        return count > 0


def acquire_booking_lock(
    student_id: int, lease_seconds: int = 360, db_path: Path | None = None
) -> str | None:
    """Claim one account's booking slot across app processes using a short DB lease."""
    now = time.time()
    token = uuid.uuid4().hex
    lease_until = now + max(60, lease_seconds)
    with get_db(db_path) as db:
        db.execute(
            """
            INSERT INTO booking_locks (student_id, lock_token, lease_until)
            VALUES (?, ?, ?)
            ON CONFLICT (student_id) DO UPDATE
            SET lock_token = ?, lease_until = ?
            WHERE booking_locks.lease_until < ?
            """,
            (student_id, token, lease_until, token, lease_until, now),
        )
        row = db.fetchone(
            "SELECT lock_token FROM booking_locks WHERE student_id = ?", (student_id,)
        )
    return token if row and row["lock_token"] == token else None


def release_booking_lock(
    student_id: int, lock_token: str, db_path: Path | None = None
) -> None:
    """Release only the lease owned by this run, leaving a newer lease intact."""
    with get_db(db_path) as db:
        db.execute(
            "DELETE FROM booking_locks WHERE student_id = ? AND lock_token = ?",
            (student_id, lock_token),
        )


def create_booking_run(
    student_id: int, trigger_type: str, db_path: Path | None = None
) -> int:
    now = _now_iso()
    with get_db(db_path) as db:
        return db.insert_returning_id(
            """
            INSERT INTO booking_runs (student_id, trigger_type, started_at, status, message)
            VALUES (?, ?, ?, 'running', 'Booking job started')
            """,
            (student_id, trigger_type, now),
        )


def finish_booking_run(
    run_id: int,
    student_id: int,
    *,
    status: str,
    message: str,
    details: dict[str, Any] | None = None,
    db_path: Path | None = None,
) -> None:
    now = _now_iso()
    safe_message = scrub_sensitive_text(message)
    details_json = scrub_sensitive_text(json.dumps(details or {}))
    with get_db(db_path) as db:
        db.execute(
            """
            UPDATE booking_runs
            SET finished_at = ?, status = ?, details_json = ?, message = ?
            WHERE id = ?
            """,
            (now, status, details_json, safe_message, run_id),
        )
        db.execute(
            """
            UPDATE students
            SET last_run_at = ?, last_run_status = ?, last_run_summary = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, status, safe_message, now, student_id),
        )


def delete_booking_run(run_id: int, db_path: Path | None = None) -> None:
    """Remove a temporary manual-check run row when no new meals needed booking."""
    with get_db(db_path) as db:
        db.execute("DELETE FROM booking_runs WHERE id = ?", (run_id,))


def bump_student_session_version(student_id: int, db_path: Path | None = None) -> None:
    """Invalidate all previously issued session cookies for a student (including merged accounts)."""
    with student_db_scope(student_id), get_db(db_path) as db:
        row = db.fetchone(
            "SELECT id, merged_into_student_id FROM students WHERE id = ?", (student_id,)
        )
        target_id = (
            int(row["merged_into_student_id"])
            if row and row.get("merged_into_student_id")
            else student_id
        )
    with student_db_scope(target_id), get_db(db_path) as db:
        db.execute(
            "UPDATE students SET session_version = session_version + 1, updated_at = ? WHERE id = ?",
            (_now_iso(), target_id),
        )


def update_student_passphrase_hash(
    student_id: int, new_hash: str, db_path: Path | None = None
) -> None:
    """Upgrade a student's stored PBKDF2 hash transparently."""
    with get_db(db_path) as db:
        db.execute(
            "UPDATE students SET dashboard_passphrase_hash = ?, updated_at = ? WHERE id = ?",
            (new_hash, _now_iso(), student_id),
        )


def list_students_by_spacebasic_account(
    user_id: str, tenant_id: str, db_path: Path | None = None
) -> list[dict[str, Any]]:
    """Return all unmerged accounts belonging to a verified SpaceBasic user & tenant ID."""
    if not user_id or not tenant_id:
        return []
    with _spacebasic_identity_scope(user_id, tenant_id), get_db(db_path) as db:
        rows = db.fetchall(
            """
            SELECT * FROM students
            WHERE spacebasic_user_id = ?
              AND spacebasic_tenant_id = ?
              AND merged_into_student_id IS NULL
            ORDER BY id ASC
            """,
            (str(user_id), str(tenant_id)),
        )
    return [_row_to_student(r) for r in rows if r is not None]  # type: ignore[misc]


def get_student_by_spacebasic_account(
    user_id: str, tenant_id: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Look up an already-enrolled canonical account by verified SpaceBasic user & tenant ID."""
    matches = list_students_by_spacebasic_account(user_id, tenant_id, db_path=db_path)
    return matches[0] if matches else None


def list_students_missing_sb_account(
    identifier: str, db_path: Path | None = None
) -> list[dict[str, Any]]:
    """Return only the signed-in identifier's account if its SpaceBasic IDs need backfill."""
    norm = normalize_login_alias(identifier)
    if not norm:
        return []
    candidates = list(dict.fromkeys([compute_anon_id(norm), norm]))
    placeholders = ", ".join("?" for _ in candidates)
    low_params = tuple(c.lower() for c in candidates)
    with _lookup_db_scope(candidates), get_db(db_path) as db:
        rows = db.fetchall(
            f"""
            SELECT * FROM students
            WHERE (spacebasic_user_id = '' OR spacebasic_tenant_id = '')
              AND encrypted_storage_state != ''
              AND merged_into_student_id IS NULL
              AND (LOWER(login_identifier) IN ({placeholders}) OR LOWER(spacebasic_email) IN ({placeholders}))
            """,  # nosec B608 - placeholders is fixed '?' list
            low_params + low_params,
        )
    return [_row_to_student(r) for r in rows if r is not None]  # type: ignore[misc]


def update_student_spacebasic_account(
    student_id: int, user_id: str, tenant_id: str, db_path: Path | None = None
) -> None:
    """Backfill verified SpaceBasic user & tenant IDs on an existing row."""
    if not user_id or not tenant_id:
        return
    with student_db_scope(student_id), get_db(db_path) as db:
        db.execute(
            "UPDATE students SET spacebasic_user_id = ?, spacebasic_tenant_id = ?, updated_at = ? WHERE id = ?",
            (str(user_id), str(tenant_id), _now_iso(), student_id),
        )


def reset_student_passphrase_and_session(
    student_id: int,
    *,
    new_passphrase_hash: str,
    encrypted_storage_state: str,
    spacebasic_user_id: str = "",
    spacebasic_tenant_id: str = "",
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Reset passphrase after OTP verification, refresh session, and revoke prior cookies."""
    now = _now_iso()
    with student_db_scope(student_id), get_db(db_path) as db:
        db.execute(
            """
            UPDATE students
            SET dashboard_passphrase_hash = ?,
                encrypted_storage_state = ?,
                connection_status = 'connected',
                session_updated_at = ?,
                session_version = session_version + 1,
                spacebasic_user_id = CASE WHEN ? != '' THEN ? ELSE spacebasic_user_id END,
                spacebasic_tenant_id = CASE WHEN ? != '' THEN ? ELSE spacebasic_tenant_id END,
                updated_at = ?
            WHERE id = ?
            """,
            (
                new_passphrase_hash,
                encrypted_storage_state,
                now,
                str(spacebasic_user_id or ""),
                str(spacebasic_user_id or ""),
                str(spacebasic_tenant_id or ""),
                str(spacebasic_tenant_id or ""),
                now,
                student_id,
            ),
        )
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def consume_otp_jti(jti: str, expires_at: float, db_path: Path | None = None) -> bool:
    """Record a single-use OTP session JTI; return False if already used."""
    now = time.time()
    with _otp_jti_db_scope(), get_db(db_path) as db:
        db.execute("DELETE FROM consumed_otp_jtis WHERE expires_at < ?", (now,))
        if db.is_pg:
            inserted = db.execute(
                "INSERT INTO consumed_otp_jtis (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING",
                (jti, expires_at),
            )
        else:
            inserted = db.execute(
                "INSERT OR IGNORE INTO consumed_otp_jtis (jti, expires_at) VALUES (?, ?)",
                (jti, expires_at),
            )
        return inserted > 0


def is_jti_consumed(jti: str, db_path: Path | None = None) -> bool:
    """Return True if a single-use JTI has already been consumed and not yet expired."""
    now = time.time()
    with _otp_jti_db_scope(), get_db(db_path) as db:
        row = db.fetchone(
            "SELECT 1 AS used FROM consumed_otp_jtis WHERE jti = ? AND expires_at >= ?",
            (jti, now),
        )
    return bool(row)


def consume_rate_limit(
    bucket_key: str,
    *,
    max_hits: int,
    window_seconds: int,
    db_path: Path | None = None,
) -> bool:
    """Atomically consume a shared per-key rate-limit slot across app instances."""
    if max_hits < 1 or window_seconds < 1:
        raise ValueError("Rate-limit thresholds must be positive.")
    now = time.time()
    cutoff = now - window_seconds
    with get_db(db_path) as db:
        row = db.fetchone(
            """
            INSERT INTO rate_limit_buckets (bucket_key, window_started_at, hits)
            VALUES (?, ?, 1)
            ON CONFLICT (bucket_key) DO UPDATE SET
                window_started_at = CASE
                    WHEN rate_limit_buckets.window_started_at <= ?
                    THEN excluded.window_started_at
                    ELSE rate_limit_buckets.window_started_at
                END,
                hits = CASE
                    WHEN rate_limit_buckets.window_started_at <= ? THEN 1
                    ELSE rate_limit_buckets.hits + 1
                END
            RETURNING hits
            """,
            (bucket_key, now, cutoff, cutoff),
        )
        if row is None:
            raise RuntimeError("Could not update the shared rate-limit bucket.")
        db.execute(
            "DELETE FROM rate_limit_buckets WHERE window_started_at < ?",
            (now - 86400,),
        )
        return int(row["hits"]) <= max_hits


def _fetch_runs_with_db(db: _DbSession, student_id: int, limit: int = 20) -> list[dict[str, Any]]:
    safe_limit = min(max(1, int(limit)), 50)
    rows = db.fetchall(
        """
        SELECT id, student_id, trigger_type, started_at, finished_at, status, details_json, message
        FROM booking_runs
        WHERE student_id = ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (student_id, safe_limit),
    )
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json") or "{}")
        result.append(item)
    return result


def _fetch_stats_with_db(db: _DbSession) -> dict[str, Any]:
    row = db.fetchone(
        """
        SELECT
            (SELECT COUNT(*) FROM students WHERE merged_into_student_id IS NULL) AS total_students,
            (SELECT COUNT(*) FROM students WHERE is_active = 1 AND merged_into_student_id IS NULL) AS active_students,
            (SELECT COUNT(*) FROM booking_runs) AS total_runs,
            (SELECT COUNT(*) FROM booking_runs WHERE status = 'success') AS successful_runs
        """
    )
    return {
        "total_students": int((row or {}).get("total_students") or 0),
        "active_students": int((row or {}).get("active_students") or 0),
        "total_runs": int((row or {}).get("total_runs") or 0),
        "successful_runs": int((row or {}).get("successful_runs") or 0),
    }


def list_booking_runs(
    student_id: int, limit: int = 20, db_path: Path | None = None
) -> list[dict[str, Any]]:
    with get_db(db_path) as db:
        return _fetch_runs_with_db(db, student_id, limit=limit)


def get_platform_stats(db_path: Path | None = None) -> dict[str, Any]:
    with get_db(db_path) as db:
        if db.is_pg:
            row = db.fetchone("SELECT * FROM public.campusmeal_platform_stats()")
            return {
                "total_students": int((row or {}).get("total_students") or 0),
                "active_students": int((row or {}).get("active_students") or 0),
                "total_runs": int((row or {}).get("total_runs") or 0),
                "successful_runs": int((row or {}).get("successful_runs") or 0),
            }
        return _fetch_stats_with_db(db)


def get_student_dashboard_bundle(
    student_id: int,
    *,
    session_version: int | None = None,
    limit: int = 20,
    include_stats: bool = False,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Fetch one student's data; platform aggregates use the privileged aggregate path."""
    with student_db_scope(student_id), get_db(db_path) as db:
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
        source_invalid = bool(
            row
            and session_version is not None
            and int(session_version) != int(row.get("session_version") or 1)
        )
        canonical_redirect_id = (
            int(row["merged_into_student_id"])
            if row and not source_invalid and row.get("merged_into_student_id") is not None
            else None
        )
    scoped_id = canonical_redirect_id if canonical_redirect_id is not None else student_id
    with student_db_scope(scoped_id), get_db(db_path) as db:
        if source_invalid:
            student = None
        else:
            if canonical_redirect_id is not None:
                row = db.fetchone("SELECT * FROM students WHERE id = ?", (canonical_redirect_id,))
            student = _row_to_student(row)
        if not student or (
            session_version is not None
            and int(session_version) != int(student.get("session_version") or 1)
        ):
            result = {
                "student": None,
                "login_identifiers": [],
                "runs": [],
                "stats": None,
            }
        else:
            aliases = [
                r["identifier"]
                for r in db.fetchall(
                    "SELECT identifier FROM student_login_aliases WHERE student_id = ? ORDER BY created_at ASC",
                    (student["id"],),
                )
            ]
            if not aliases and student.get("login_identifier"):
                aliases = [str(student["login_identifier"]).lower()]
            runs = _fetch_runs_with_db(db, student["id"], limit=limit)
            result = {
                "student": student,
                "login_identifiers": aliases,
                "runs": runs,
                "stats": None,
            }
    if include_stats:
        result["stats"] = get_platform_stats(db_path=db_path)
    return result
