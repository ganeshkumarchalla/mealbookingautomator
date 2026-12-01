"""Dual-backend database layer: PostgreSQL (DATABASE_URL/POSTGRES_URL) and SQLite fallback."""

from __future__ import annotations

import json
import os
import sqlite3
import ssl
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qs, unquote, urlparse

import pg8000.dbapi

from app.config import DB_PATH, IS_VERCEL, IST


def _now_iso() -> str:
    return datetime.now(IST).isoformat(timespec="seconds")


def get_postgres_dsn() -> str:
    return (
        os.environ.get("DATABASE_URL", "").strip()
        or os.environ.get("POSTGRES_URL", "").strip()
        or os.environ.get("POSTGRES_PRISMA_URL", "").strip()
    )


def database_backend_kind(db_path: Path | None = None) -> str:
    if db_path is not None:
        return "sqlite"
    if get_postgres_dsn():
        return "postgres"
    return "sqlite-ephemeral" if IS_VERCEL else "sqlite"


def _connect_postgres(dsn: str):
    parsed = urlparse(dsn)
    user = unquote(parsed.username or "")
    password = unquote(parsed.password or "")
    host = parsed.hostname or "localhost"
    port = parsed.port or 5432
    database = (parsed.path or "/postgres").lstrip("/") or "postgres"
    qs = parse_qs(parsed.query)
    sslmode = (qs.get("sslmode") or [""])[0].lower()

    ssl_context = None
    if sslmode != "disable" and host not in ("localhost", "127.0.0.1"):
        ssl_context = ssl.create_default_context()

    return pg8000.dbapi.connect(
        user=user,
        password=password,
        host=host,
        port=port,
        database=database,
        ssl_context=ssl_context,
        timeout=15,
    )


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


@contextmanager
def get_db(db_path: Path | None = None) -> Iterator[_DbSession]:
    dsn = "" if db_path is not None else get_postgres_dsn()
    if dsn:
        conn = _connect_postgres(dsn)
        try:
            yield _DbSession(conn, is_pg=True)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        return

    path = db_path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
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


def init_db(db_path: Path | None = None) -> None:
    """Create or migrate tables safely on either PostgreSQL or SQLite."""
    with get_db(db_path) as db:
        if db.is_pg:
            cur = db.conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS students (
                    id SERIAL PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    university_name TEXT NOT NULL DEFAULT '',
                    spacebasic_email TEXT NOT NULL UNIQUE,
                    login_method TEXT NOT NULL DEFAULT 'email_password',
                    login_identifier TEXT NOT NULL UNIQUE,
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
                    last_run_summary TEXT
                )
                """
            )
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
            return

        # SQLite schema & safe column migrations
        db.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                university_name TEXT NOT NULL DEFAULT '',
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
                last_run_summary TEXT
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
            """
        )
        _ensure_sqlite_column(db.conn, "students", "login_method", "TEXT NOT NULL DEFAULT 'email_password'")
        _ensure_sqlite_column(db.conn, "students", "login_identifier", "TEXT NOT NULL DEFAULT ''")
        _ensure_sqlite_column(db.conn, "students", "encrypted_storage_state", "TEXT NOT NULL DEFAULT ''")
        _ensure_sqlite_column(db.conn, "students", "connection_status", "TEXT NOT NULL DEFAULT 'connected'")
        _ensure_sqlite_column(db.conn, "students", "session_updated_at", "TEXT")
        db.conn.execute(
            "UPDATE students SET login_identifier = spacebasic_email WHERE login_identifier = ''"
        )
        db.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_students_login_identifier ON students(login_identifier)"
        )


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
    return {
        k: v
        for k, v in student.items()
        if k
        not in (
            "encrypted_spacebasic_password",
            "encrypted_storage_state",
            "dashboard_passphrase_hash",
        )
    }


def normalize_identifier(login_method: str, identifier: str) -> str:
    val = identifier.strip()
    if login_method.startswith("mobile"):
        return "".join(ch for ch in val if ch.isdigit() or ch == "+")
    return val.lower()


def upsert_student(
    *,
    full_name: str,
    university_name: str,
    spacebasic_email: str,
    encrypted_spacebasic_password: str,
    dashboard_passphrase_hash: str,
    login_method: str = "email_password",
    login_identifier: str | None = None,
    encrypted_storage_state: str = "",
    connection_status: str = "connected",
    book_breakfast: bool = True,
    book_lunch: bool = True,
    book_dinner: bool = True,
    diet_priority: list[str] | None = None,
    only_if_non_veg_or_egg: bool = False,
    verify_enabled: bool = True,
    db_path: Path | None = None,
) -> dict[str, Any]:
    ident = normalize_identifier(login_method, login_identifier or spacebasic_email)
    email_col = ident if not login_method.startswith("mobile") else (
        spacebasic_email.strip().lower() or ident
    )
    now = _now_iso()
    priority_json = json.dumps(diet_priority or ["non_veg", "eggetarian", "veg"])
    session_ts = now if encrypted_storage_state else None

    with get_db(db_path) as db:
        db.execute(
            """
            INSERT INTO students (
                full_name, university_name, spacebasic_email,
                login_method, login_identifier,
                encrypted_spacebasic_password, encrypted_storage_state,
                connection_status, session_updated_at,
                dashboard_passphrase_hash,
                is_active, book_breakfast, book_lunch, book_dinner,
                diet_priority, only_if_non_veg_or_egg, verify_enabled,
                consent_accepted_at, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                full_name.strip(),
                university_name.strip(),
                email_col,
                login_method,
                ident,
                encrypted_spacebasic_password,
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
            ),
        )
        row = db.fetchone("SELECT * FROM students WHERE login_identifier = ?", (ident,))
    return _row_to_student(row)  # type: ignore[return-value]


def get_student_by_identifier(
    identifier: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    raw = identifier.strip()
    low = raw.lower()
    digits = "".join(ch for ch in raw if ch.isdigit() or ch == "+")
    with get_db(db_path) as db:
        row = db.fetchone(
            """
            SELECT * FROM students
            WHERE login_identifier = ? OR spacebasic_email = ? OR (? != '' AND login_identifier = ?)
            """,
            (low, low, digits, digits),
        )
    return _row_to_student(row)


def get_student_by_email(email: str, db_path: Path | None = None) -> dict[str, Any] | None:
    return get_student_by_identifier(email, db_path=db_path)


def get_student_by_id(student_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_db(db_path) as db:
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def list_active_students(
    *, verify_only: bool = False, db_path: Path | None = None
) -> list[dict[str, Any]]:
    query = "SELECT * FROM students WHERE is_active = 1"
    if verify_only:
        query += " AND verify_enabled = 1"
    query += " ORDER BY id ASC"
    with get_db(db_path) as db:
        rows = db.fetchall(query)
    return [_row_to_student(r) for r in rows if r is not None]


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
        updates.append("encrypted_spacebasic_password = ?")
        params.append(encrypted_spacebasic_password)

    params.append(student_id)
    with get_db(db_path) as db:
        db.execute(f"UPDATE students SET {', '.join(updates)} WHERE id = ?", params)
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def update_student_preferences(
    student_id: int,
    *,
    full_name: str | None = None,
    university_name: str | None = None,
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
        ("full_name", full_name.strip() if full_name is not None else None),
        ("university_name", university_name.strip() if university_name is not None else None),
        ("is_active", int(is_active) if is_active is not None else None),
        ("book_breakfast", int(book_breakfast) if book_breakfast is not None else None),
        ("book_lunch", int(book_lunch) if book_lunch is not None else None),
        ("book_dinner", int(book_dinner) if book_dinner is not None else None),
        ("diet_priority", json.dumps(diet_priority) if diet_priority is not None else None),
        (
            "only_if_non_veg_or_egg",
            int(only_if_non_veg_or_egg) if only_if_non_veg_or_egg is not None else None,
        ),
        ("verify_enabled", int(verify_enabled) if verify_enabled is not None else None),
        ("encrypted_spacebasic_password", encrypted_spacebasic_password),
    ]
    for col, val in mapping:
        if val is not None:
            updates.append(f"{col} = ?")
            params.append(val)

    params.append(student_id)
    with get_db(db_path) as db:
        db.execute(f"UPDATE students SET {', '.join(updates)} WHERE id = ?", params)
        row = db.fetchone("SELECT * FROM students WHERE id = ?", (student_id,))
    return _row_to_student(row)


def delete_student(student_id: int, db_path: Path | None = None) -> bool:
    with get_db(db_path) as db:
        count = db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        return count > 0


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
    details_json = json.dumps(details or {})
    with get_db(db_path) as db:
        db.execute(
            """
            UPDATE booking_runs
            SET finished_at = ?, status = ?, details_json = ?, message = ?
            WHERE id = ?
            """,
            (now, status, details_json, message, run_id),
        )
        db.execute(
            """
            UPDATE students
            SET last_run_at = ?, last_run_status = ?, last_run_summary = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, status, message, now, student_id),
        )


def list_booking_runs(
    student_id: int, limit: int = 20, db_path: Path | None = None
) -> list[dict[str, Any]]:
    with get_db(db_path) as db:
        rows = db.fetchall(
            """
            SELECT id, student_id, trigger_type, started_at, finished_at, status, details_json, message
            FROM booking_runs
            WHERE student_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (student_id, limit),
        )
    result = []
    for row in rows:
        item = dict(row)
        item["details"] = json.loads(item.pop("details_json") or "{}")
        result.append(item)
    return result


def get_platform_stats(db_path: Path | None = None) -> dict[str, Any]:
    with get_db(db_path) as db:
        total_students = int(db.fetchone("SELECT COUNT(*) AS c FROM students")["c"])  # type: ignore[index]
        active_students = int(
            db.fetchone("SELECT COUNT(*) AS c FROM students WHERE is_active = 1")["c"]  # type: ignore[index]
        )
        total_runs = int(db.fetchone("SELECT COUNT(*) AS c FROM booking_runs")["c"])  # type: ignore[index]
        successful_runs = int(
            db.fetchone("SELECT COUNT(*) AS c FROM booking_runs WHERE status = 'success'")["c"]  # type: ignore[index]
        )
    return {
        "total_students": total_students,
        "active_students": active_students,
        "total_runs": total_runs,
        "successful_runs": successful_runs,
    }
