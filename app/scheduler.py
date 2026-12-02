"""Daily 7:00 PM IST booking & 8:00 PM IST verification scheduler."""

from __future__ import annotations

import asyncio
import logging
import weakref
from pathlib import Path
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from app.config import (
    DEFAULT_BOOKING_HOUR,
    DEFAULT_BOOKING_MINUTE,
    DEFAULT_VERIFY_HOUR,
    DEFAULT_VERIFY_MINUTE,
    IST,
    MAX_CONCURRENT_RUNS,
)
from app.database import (
    create_booking_run,
    acquire_booking_lock,
    delete_booking_run,
    finish_booking_run,
    get_student_by_id,
    list_active_students,
    release_booking_lock,
    update_student_session,
)
from app.security import decrypt_secret, encrypt_secret
from app.spacebasic import BookingPreferences, run_spacebasic_booking

logger = logging.getLogger("autobooker.scheduler")

_ACTIVE_STUDENT_JOBS: set[int] = set()
_LOOP_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _booking_semaphore() -> asyncio.Semaphore:
    """Share one concurrency limit across manual and scheduled runs per event loop."""
    loop = asyncio.get_running_loop()
    semaphore = _LOOP_SEMAPHORES.get(loop)
    if semaphore is None:
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_RUNS)
        _LOOP_SEMAPHORES[loop] = semaphore
    return semaphore


async def execute_student_booking(
    student_id: int,
    trigger_type: str = "manual_test",
    db_path: Path | None = None,
    semaphore: asyncio.Semaphore | None = None,
) -> dict[str, Any]:
    """Run SpaceBasic booking/verification with persistent session and Meal-Only Firewall."""
    if student_id in _ACTIVE_STUDENT_JOBS:
        return {"status": "busy", "message": "A booking run is already in progress for your account."}

    student = get_student_by_id(student_id, db_path=db_path)
    if student is None:
        return {"status": "error", "message": "Student account not found."}

    _ACTIVE_STUDENT_JOBS.add(student_id)
    run_id: int | None = None
    lock_token: str | None = None
    sem: asyncio.Semaphore | None = None
    sem_acquired = False

    try:
        sem = semaphore or _booking_semaphore()
        await sem.acquire()
        sem_acquired = True
        lock_token = acquire_booking_lock(student_id, db_path=db_path)
        if lock_token is None:
            return {"status": "busy", "message": "A booking run is already in progress for your account."}
        run_id = create_booking_run(student_id, trigger_type, db_path=db_path)
        ident = student.get("login_identifier") or student["spacebasic_email"]
        password = (
            decrypt_secret(
                student["encrypted_spacebasic_password"], context_aad=f"pw:{ident}"
            )
            if student.get("encrypted_spacebasic_password")
            else ""
        )
        storage_state = (
            decrypt_secret(
                student["encrypted_storage_state"], context_aad=f"sess:{ident}"
            )
            if student.get("encrypted_storage_state")
            else ""
        )
        email = (
            student["spacebasic_email"]
            if not student.get("login_method", "").startswith("mobile")
            else ""
        )

        prefs = BookingPreferences(
            book_breakfast=student["book_breakfast"],
            book_lunch=student["book_lunch"],
            book_dinner=student["book_dinner"],
            diet_priority=student["diet_priority"],
            only_if_non_veg_or_egg=student["only_if_non_veg_or_egg"],
        )

        last_exc: Exception | None = None
        result: dict[str, Any] = {}
        for attempt in range(2):
            try:
                result = await run_spacebasic_booking(
                    email=email,
                    password=password,
                    prefs=prefs,
                    storage_state_json=storage_state,
                )
                if result.get("status") != "error" or attempt == 1:
                    break
            except Exception as exc:
                last_exc = exc
                if attempt == 1:
                    raise
            await asyncio.sleep(1.5)
        if not result and last_exc is not None:
            raise last_exc

        if result.get("storage_state_json"):
            update_student_session(
                student_id,
                encrypted_storage_state=encrypt_secret(
                    result["storage_state_json"], context_aad=f"sess:{ident}"
                ),
                connection_status="connected",
                db_path=db_path,
            )
        elif result["status"] in ("reauth_required", "auth_failed"):
            update_student_session(
                student_id,
                connection_status="reauth_required",
                db_path=db_path,
            )

        if (
            result.get("status") == "success"
            and not result.get("booked")
            and not result.get("errors")
        ):
            if run_id is not None:
                delete_booking_run(run_id, db_path=db_path)
            if result.get("already_booked"):
                if trigger_type == "manual_test":
                    result["status"] = "already_booked"
                    result["duplicate_skipped"] = True
                    result["message"] = f"Meals already booked! {result.get('message', '')}".strip()
                else:
                    result["duplicate_skipped"] = True
            return result

        finish_booking_run(
            run_id,
            student_id,
            status=result["status"],
            message=result["message"],
            details={
                "tabs": result.get("tabs", {}),
                "booked": result.get("booked", []),
                "already_booked": result.get("already_booked", []),
                "skipped": result.get("skipped", []),
                "errors": result.get("errors", []),
                "firewall": result.get("firewall", {}),
            },
            db_path=db_path,
        )
        return result
    except Exception as exc:
        detail = str(exc).strip() or "No additional diagnostic was provided."
        msg = f"Job failed ({type(exc).__name__}): {detail}"
        if run_id is not None:
            try:
                finish_booking_run(
                    run_id,
                    student_id,
                    status="error",
                    message=msg,
                    details={"errors": [msg]},
                    db_path=db_path,
                )
            except Exception:
                logger.exception("Could not save failure details for booking run %s", run_id)
        logger.exception("Meal booking run failed for student %s", student_id)
        return {"status": "error", "message": msg}
    finally:
        if sem_acquired and sem is not None:
            sem.release()
        if lock_token is not None:
            try:
                release_booking_lock(student_id, lock_token, db_path=db_path)
            except Exception:
                logger.exception("Could not release booking lease for student %s", student_id)
        _ACTIVE_STUDENT_JOBS.discard(student_id)


async def run_batch_booking(trigger_type: str = "scheduled_book") -> dict[str, Any]:
    """Execute scheduled booking, verification, or post-7PM catch-up across active students."""
    verify_only = trigger_type == "scheduled_verify"
    unrun_only = trigger_type == "scheduled_catchup"
    students = list_active_students(verify_only=verify_only, unrun_only=unrun_only)
    logger.info("Starting %s batch for %d student(s).", trigger_type, len(students))
    if not students:
        return {
            "trigger_type": trigger_type,
            "total": 0,
            "succeeded": 0,
            "failed": 0,
            "reauth_required": 0,
            "busy": 0,
        }

    # Keep memory use bounded for large campuses. Only the configured number of
    # workers exist, regardless of how many members are enrolled.
    results: list[dict[str, Any] | Exception | None] = [None] * len(students)
    next_index = 0
    index_lock = asyncio.Lock()

    async def worker() -> None:
        nonlocal next_index
        while True:
            async with index_lock:
                if next_index >= len(students):
                    return
                index = next_index
                next_index += 1
            try:
                results[index] = await execute_student_booking(
                    students[index]["id"], trigger_type=trigger_type
                )
            except Exception as exc:
                results[index] = exc

    await asyncio.gather(*(worker() for _ in range(min(MAX_CONCURRENT_RUNS, len(students)))))

    succeeded = 0
    failed = 0
    reauth_required = 0
    busy = 0
    for res in results:
        if isinstance(res, Exception) or res is None:
            failed += 1
            continue
        st = res.get("status")
        if st in ("success", "already_booked", "skipped"):
            succeeded += 1
        elif st in ("reauth_required", "auth_failed"):
            reauth_required += 1
        elif st == "busy":
            busy += 1
        else:
            failed += 1

    summary = {
        "trigger_type": trigger_type,
        "total": len(students),
        "succeeded": succeeded,
        "failed": failed,
        "reauth_required": reauth_required,
        "busy": busy,
    }
    logger.info("Finished %s batch: %s", trigger_type, summary)
    return summary


def create_scheduler() -> AsyncIOScheduler:
    """Configure APScheduler in Asia/Kolkata for 7:00 PM booking and 8:00 PM verification."""
    scheduler = AsyncIOScheduler(timezone=IST)
    scheduler.add_job(
        run_batch_booking,
        trigger=CronTrigger(
            hour=DEFAULT_BOOKING_HOUR,
            minute=DEFAULT_BOOKING_MINUTE,
            timezone=IST,
        ),
        kwargs={"trigger_type": "scheduled_book"},
        id="daily_booking_19_ist",
        name="Daily 7:00 PM IST Meal Booking",
        replace_existing=True,
        misfire_grace_time=900,
    )
    scheduler.add_job(
        run_batch_booking,
        trigger=CronTrigger(
            hour=DEFAULT_VERIFY_HOUR,
            minute=DEFAULT_VERIFY_MINUTE,
            timezone=IST,
        ),
        kwargs={"trigger_type": "scheduled_verify"},
        id="daily_verify_20_ist",
        name="Daily 8:00 PM IST Verification Pass",
        replace_existing=True,
        misfire_grace_time=900,
    )
    return scheduler


def _next_ist_occurrence(hour: int, minute: int) -> str:
    from datetime import datetime, timedelta

    now = datetime.now(IST)
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target += timedelta(days=1)
    return target.isoformat(timespec="seconds")


def get_next_run_times(scheduler: AsyncIOScheduler | None) -> dict[str, str | None]:
    """Return ISO timestamps for the next 7:00 PM and 8:00 PM IST runs."""
    if scheduler is None:
        return {
            "next_booking_ist": _next_ist_occurrence(
                DEFAULT_BOOKING_HOUR, DEFAULT_BOOKING_MINUTE
            ),
            "next_verify_ist": _next_ist_occurrence(
                DEFAULT_VERIFY_HOUR, DEFAULT_VERIFY_MINUTE
            ),
        }
    book_job = scheduler.get_job("daily_booking_19_ist")
    verify_job = scheduler.get_job("daily_verify_20_ist")
    return {
        "next_booking_ist": (
            book_job.next_run_time.astimezone(IST).isoformat(timespec="seconds")
            if book_job and book_job.next_run_time
            else _next_ist_occurrence(DEFAULT_BOOKING_HOUR, DEFAULT_BOOKING_MINUTE)
        ),
        "next_verify_ist": (
            verify_job.next_run_time.astimezone(IST).isoformat(timespec="seconds")
            if verify_job and verify_job.next_run_time
            else _next_ist_occurrence(DEFAULT_VERIFY_HOUR, DEFAULT_VERIFY_MINUTE)
        ),
    }
