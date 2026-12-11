"""Evening-only automated meal booking and verification scheduler (after 6:00 PM IST)."""

from __future__ import annotations

import asyncio
import functools
import inspect
import logging
import weakref

import anyio
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger

from app.config import (
    DEFAULT_BOOKING_HOUR,
    DEFAULT_BOOKING_MINUTE,
    DEFAULT_VERIFY_HOUR,
    DEFAULT_VERIFY_MINUTE,
    EVENING_OPEN_BOOKING_HOUR,
    EVENING_OPEN_BOOKING_MINUTE,
    EVENING_RETRY_BOOKING_HOUR,
    EVENING_RETRY_BOOKING_MINUTE,
    FINAL_BOOKING_HOUR,
    FINAL_BOOKING_MINUTE,
    IST,
    MAX_CONCURRENT_RUNS,
)
from app.database import (
    create_booking_run,
    acquire_booking_lock,
    delete_booking_run,
    finish_booking_run,
    get_booking_date_override,
    get_student_by_id,
    list_active_students,
    privileged_db_scope,
    release_booking_lock,
    student_db_scope,
    update_student_session,
)
from app.policies import has_booking_policy_authorization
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


async def _run_sync(fn, /, *args, **kwargs):
    """Run synchronous DB helpers off the asyncio event loop."""
    return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))


def is_booking_run_allowed(
    student: dict[str, Any], now: datetime | None = None
) -> bool:
    """Apply residence rules to the meal date targeted by this run (tomorrow)."""
    local_now = now or datetime.now(IST)
    residence_type = student.get("residence_type")
    if residence_type not in {"v_hostel", "day_scholar", "outside_hostel_pg"}:
        return False
    target_weekday = (local_now.date() + timedelta(days=1)).weekday()
    if residence_type == "v_hostel":
        return True
    if residence_type == "outside_hostel_pg":
        return target_weekday < 5
    return target_weekday < 6


def _residence_schedule_skip_dates(
    student: dict[str, Any], now: datetime
) -> set[str]:
    """Block meal dates forbidden by the resident's schedule, not just run day."""
    residence_type = student.get("residence_type")
    if residence_type not in {"day_scholar", "outside_hostel_pg"}:
        return set()

    blocked_dates: set[str] = set()
    for offset in (0, 1):
        meal_date = now.date() + timedelta(days=offset)
        weekday = meal_date.weekday()
        if (residence_type == "day_scholar" and weekday == 6) or (
            residence_type == "outside_hostel_pg" and weekday >= 5
        ):
            blocked_dates.add(meal_date.isoformat())
    return blocked_dates


def _booking_preferences_for_student(student: dict[str, Any]) -> BookingPreferences:
    """Restrict day scholars and outside-hostel/PG residents to lunch only."""
    if student.get("residence_type") in {"day_scholar", "outside_hostel_pg"}:
        return BookingPreferences(
            book_breakfast=False,
            book_lunch=True,
            book_dinner=False,
            diet_priority=student["diet_priority"],
            only_if_non_veg_or_egg=student["only_if_non_veg_or_egg"],
        )
    return BookingPreferences(
        book_breakfast=student["book_breakfast"],
        book_lunch=student["book_lunch"],
        book_dinner=student["book_dinner"],
        diet_priority=student["diet_priority"],
        only_if_non_veg_or_egg=student["only_if_non_veg_or_egg"],
    )


async def execute_student_booking(
    student_id: int,
    trigger_type: str = "manual_test",
    db_path: Path | None = None,
    semaphore: asyncio.Semaphore | None = None,
    holiday_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run SpaceBasic booking/verification with persistent session and Meal-Only Firewall."""
    if student_id in _ACTIVE_STUDENT_JOBS:
        return {"status": "busy", "message": "A booking run is already in progress for your account."}

    student = await _run_sync(get_student_by_id, student_id, db_path=db_path)
    if student is None:
        return {"status": "error", "message": "Student account not found."}
    canonical_id = int(student.get("id") or student_id)
    if canonical_id in _ACTIVE_STUDENT_JOBS:
        return {"status": "busy", "message": "A booking run is already in progress for your account."}
    if not has_booking_policy_authorization(student):
        return {
            "status": "consent_required",
            "message": "Accept the current Terms and Schedule Policy before bookings can run.",
        }
    booking_now = datetime.now(IST)
    if not is_booking_run_allowed(student, booking_now):
        residence_type = student.get("residence_type")
        target_date = booking_now.date() + timedelta(days=1)
        target_weekday = target_date.weekday()
        if residence_type not in {"v_hostel", "day_scholar", "outside_hostel_pg"}:
            message = "Residence type is not set. Booking is paused until your residence is confirmed."
        elif residence_type == "outside_hostel_pg" and target_weekday >= 5:
            message = (
                "Outside Hostel / PG bookings only cover Monday–Friday meal dates. "
                "This run targets the weekend, so no booking was attempted. "
                "The next eligible run is Sunday for Monday's meal."
            )
        elif residence_type == "day_scholar" and target_weekday == 6:
            message = (
                "Day Scholar bookings only cover Monday–Saturday meal dates. "
                "This run targets Sunday, so no booking was attempted. "
                "The next eligible run is Sunday for Monday's meal."
            )
        else:
            message = "This residence type is not eligible for the next meal date."
        return {
            "status": "skipped",
            "message": message,
        }

    _ACTIVE_STUDENT_JOBS.add(canonical_id)
    run_id: int | None = None
    lock_token: str | None = None
    sem: asyncio.Semaphore | None = None
    sem_acquired = False

    try:
        with student_db_scope(canonical_id):
            residence_type = student.get("residence_type")
            today_date = booking_now.date().isoformat()
            tomorrow_date = (booking_now.date() + timedelta(days=1)).isoformat()

            def _is_date_paused(override_row: dict[str, Any] | None) -> bool:
                return bool(
                    override_row
                    and (
                        (residence_type == "day_scholar" and override_row.get("day_scholar_paused"))
                        or (
                            residence_type == "outside_hostel_pg"
                            and override_row.get("outside_hostel_pg_paused")
                        )
                    )
                )

            skip_dates: set[str] = set()
            skip_meals_by_date: dict[str, set[str]] = {}

            def _apply_override(target_date: str, override_row: dict[str, Any] | None) -> None:
                if not _is_date_paused(override_row):
                    return
                paused_meals = {
                    str(m).strip().lower()
                    for m in ((override_row or {}).get("paused_meals") or ("breakfast", "lunch", "dinner"))
                }
                if not paused_meals or {"breakfast", "lunch", "dinner"}.issubset(paused_meals):
                    skip_dates.add(target_date)
                else:
                    skip_meals_by_date[target_date] = paused_meals

            if holiday_override is None:
                def _load_overrides() -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
                    with privileged_db_scope("background"):
                        return (
                            get_booking_date_override(today_date, db_path=db_path),
                            get_booking_date_override(tomorrow_date, db_path=db_path),
                        )

                today_override, tomorrow_override = await _run_sync(_load_overrides)
                _apply_override(today_date, today_override)
                _apply_override(tomorrow_date, tomorrow_override)
            else:
                override_date = str(holiday_override.get("booking_date") or tomorrow_date)
                _apply_override(override_date, holiday_override)

            sem = semaphore or _booking_semaphore()
            await sem.acquire()
            sem_acquired = True
            lock_token = await _run_sync(acquire_booking_lock, canonical_id, db_path=db_path)
            if lock_token is None:
                return {"status": "busy", "message": "A booking run is already in progress for your account."}
            run_id = await _run_sync(create_booking_run, canonical_id, trigger_type, db_path=db_path)
            ident = student.get("login_identifier") or student["spacebasic_email"]
            storage_state = (
                decrypt_secret(
                    student["encrypted_storage_state"], context_aad=f"sess:{ident}"
                )
                if student.get("encrypted_storage_state")
                else ""
            )

            prefs = _booking_preferences_for_student(student)
            booking_kwargs: dict[str, Any] = {
                "prefs": prefs,
                "storage_state_json": storage_state,
            }
            try:
                sig = inspect.signature(run_spacebasic_booking)
                if "target_today_ist" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    booking_kwargs["target_today_ist"] = booking_now.date()
            except (TypeError, ValueError):
                pass
            schedule_skip_dates = _residence_schedule_skip_dates(student, booking_now)
            if schedule_skip_dates:
                booking_kwargs["schedule_skip_dates"] = schedule_skip_dates
            if skip_dates:
                booking_kwargs["skip_dates"] = skip_dates
            if skip_meals_by_date:
                booking_kwargs["skip_meals_by_date"] = skip_meals_by_date

            last_exc: Exception | None = None
            result: dict[str, Any] = {}
            for attempt in range(2):
                try:
                    result = await run_spacebasic_booking(**booking_kwargs)
                    if result.get("status") != "error" or attempt == 1:
                        break
                    refreshed_state = str(result.get("storage_state_json") or "")
                    if refreshed_state:
                        booking_kwargs["storage_state_json"] = refreshed_state
                except Exception as exc:
                    last_exc = exc
                    if attempt == 1:
                        raise
                await asyncio.sleep(1.5)
            if not result and last_exc is not None:
                raise last_exc

            # A completed inspection is not a successful booking when SpaceBasic
            # confirmed no new or existing meal reservations. Keep the persisted
            # run outcome truthful so the dashboard cannot report a false success.
            if (
                result.get("status") == "success"
                and not result.get("booked")
                and not result.get("already_booked")
            ):
                result["status"] = "skipped"
                message = str(result.get("message") or "").strip()
                if not message.lower().startswith("no meals were booked"):
                    result["message"] = (
                        f"No meals were booked. {message}" if message else "No meals were booked."
                    )

            if result.get("storage_state_json"):
                await _run_sync(
                    update_student_session,
                    canonical_id,
                    encrypted_storage_state=encrypt_secret(
                        result["storage_state_json"], context_aad=f"sess:{ident}"
                    ),
                    connection_status=(
                        "reauth_required"
                        if result["status"] in ("reauth_required", "auth_failed")
                        else "connected"
                    ),
                    db_path=db_path,
                )
            elif result["status"] in ("reauth_required", "auth_failed"):
                await _run_sync(
                    update_student_session,
                    canonical_id,
                    connection_status="reauth_required",
                    db_path=db_path,
                )

            if (
                result.get("status") == "success"
                and not result.get("booked")
                and not result.get("errors")
                and not result.get("skipped")
            ):
                if run_id is not None:
                    await _run_sync(delete_booking_run, run_id, db_path=db_path)
                if result.get("already_booked"):
                    if trigger_type == "manual_test":
                        result["status"] = "already_booked"
                        result["duplicate_skipped"] = True
                        by_date: dict[str, int] = {}
                        for meal in result.get("already_booked", []):
                            meal_date = str(meal.get("meal_date") or "an upcoming date")
                            by_date[meal_date] = by_date.get(meal_date, 0) + 1
                        confirmations = ", ".join(
                            f"{count} for {meal_date}" for meal_date, count in by_date.items()
                        )
                        meal_count = len(result.get("already_booked", []))
                        meal_label = "meal" if meal_count == 1 else "meals"
                        result["message"] = (
                            "No new meals were booked in this manual run. "
                            f"SpaceBasic currently reports {meal_count} {meal_label} already confirmed"
                            f"{': ' + confirmations if confirmations else ''}."
                        )
                    else:
                        result["duplicate_skipped"] = True
                return result

            await _run_sync(
                finish_booking_run,
                run_id,
                canonical_id,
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
        msg = f"Booking job failed ({type(exc).__name__})."
        if run_id is not None:
            try:
                with student_db_scope(canonical_id):
                    await _run_sync(
                        finish_booking_run,
                        run_id,
                        canonical_id,
                        status="error",
                        message=msg,
                        details={"errors": [msg]},
                        db_path=db_path,
                    )
            except Exception:
                logger.exception("Could not save failure details for booking run %s", run_id)
        logger.exception("Meal booking run failed for student %s", canonical_id)
        return {"status": "error", "message": msg}
    finally:
        if sem_acquired and sem is not None:
            sem.release()
        if lock_token is not None:
            try:
                with student_db_scope(canonical_id):
                    await _run_sync(release_booking_lock, canonical_id, lock_token, db_path=db_path)
            except Exception:
                logger.exception("Could not release booking lease for student %s", canonical_id)
        _ACTIVE_STUDENT_JOBS.discard(canonical_id)


async def _run_batch_booking(trigger_type: str = "scheduled_book") -> dict[str, Any]:
    """Execute a booking batch across active students eligible for today's bookings."""
    verify_only = trigger_type == "scheduled_verify"
    unrun_only = trigger_type == "scheduled_catchup"
    all_students = await _run_sync(list_active_students, verify_only=verify_only, unrun_only=unrun_only)
    policy_required = sum(
        not has_booking_policy_authorization(student) for student in all_students
    )
    students = [
        student
        for student in all_students
        if has_booking_policy_authorization(student)
    ]
    local_now = datetime.now(IST)
    students = [
        student for student in students if is_booking_run_allowed(student, local_now)
    ]
    batch_count = (len(students) + MAX_CONCURRENT_RUNS - 1) // MAX_CONCURRENT_RUNS
    logger.info("Starting %s batch for %d student(s).", trigger_type, len(students))
    if not students:
        return {
            "trigger_type": trigger_type,
            "total": 0,
            "succeeded": 0,
            "failed": 0,
            "reauth_required": 0,
            "busy": 0,
            "policy_required": policy_required,
            "batches": 0,
        }

    # Run a bounded group at a time. Only MAX_CONCURRENT_RUNS students can
    # contact SpaceBasic concurrently, and later groups wait for the prior one.
    results: list[dict[str, Any] | Exception | None] = []
    for batch_index, start in enumerate(
        range(0, len(students), MAX_CONCURRENT_RUNS), start=1
    ):
        batch = students[start : start + MAX_CONCURRENT_RUNS]
        logger.info(
            "Processing %s batch %d/%d (%d student(s)).",
            trigger_type,
            batch_index,
            batch_count,
            len(batch),
        )

        async def run_one(student: dict[str, Any]):
            try:
                return await execute_student_booking(
                    student["id"], trigger_type=trigger_type
                )
            except Exception as exc:
                return exc

        results.extend(await asyncio.gather(*(run_one(student) for student in batch)))
        if batch_index < batch_count:
            await asyncio.sleep(1.0)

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
        "policy_required": policy_required,
        "batches": batch_count,
    }
    logger.info("Finished %s batch: %s", trigger_type, summary)
    return summary


async def run_batch_booking(trigger_type: str = "scheduled_book") -> dict[str, Any]:
    """Run all-student work only through the dedicated privileged database role."""
    with privileged_db_scope("background"):
        return await _run_batch_booking(trigger_type)


def create_scheduler() -> AsyncIOScheduler:
    """Schedule after-6 PM IST booking passes, verification, and a pre-9 PM sweep."""
    scheduler = AsyncIOScheduler(timezone=IST)
    scheduler.add_job(
        run_batch_booking,
        trigger=CronTrigger(
            hour=EVENING_OPEN_BOOKING_HOUR,
            minute=EVENING_OPEN_BOOKING_MINUTE,
            timezone=IST,
        ),
        kwargs={"trigger_type": "scheduled_book"},
        id="daily_booking_1815_ist",
        name="Daily 6:15 PM IST Meal Booking",
        replace_existing=True,
        misfire_grace_time=900,
    )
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
            hour=EVENING_RETRY_BOOKING_HOUR,
            minute=EVENING_RETRY_BOOKING_MINUTE,
            timezone=IST,
        ),
        kwargs={"trigger_type": "scheduled_book"},
        id="daily_booking_1930_ist",
        name="Daily 7:30 PM IST Meal Booking Retry",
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
    scheduler.add_job(
        run_batch_booking,
        trigger=CronTrigger(
            hour=FINAL_BOOKING_HOUR,
            minute=FINAL_BOOKING_MINUTE,
            timezone=IST,
        ),
        kwargs={"trigger_type": "scheduled_book"},
        id="daily_booking_2030_ist",
        name="Daily 8:30 PM IST Pre-9 PM Final Sweep",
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
    """Return ISO timestamps for the next booking attempt and verification in IST."""
    booking_times = (
        (EVENING_OPEN_BOOKING_HOUR, EVENING_OPEN_BOOKING_MINUTE),
        (DEFAULT_BOOKING_HOUR, DEFAULT_BOOKING_MINUTE),
        (EVENING_RETRY_BOOKING_HOUR, EVENING_RETRY_BOOKING_MINUTE),
        (FINAL_BOOKING_HOUR, FINAL_BOOKING_MINUTE),
    )
    if scheduler is None:
        return {
            "next_booking_ist": min(
                _next_ist_occurrence(hour, minute) for hour, minute in booking_times
            ),
            "next_verify_ist": _next_ist_occurrence(
                DEFAULT_VERIFY_HOUR, DEFAULT_VERIFY_MINUTE
            ),
        }
    booking_jobs = [
        scheduler.get_job(job_id)
        for job_id in (
            "daily_booking_1815_ist",
            "daily_booking_19_ist",
            "daily_booking_1930_ist",
            "daily_booking_2030_ist",
        )
    ]
    verify_job = scheduler.get_job("daily_verify_20_ist")
    next_bookings = [
        job.next_run_time for job in booking_jobs if job and job.next_run_time
    ]
    return {
        "next_booking_ist": (
            min(next_bookings).astimezone(IST).isoformat(timespec="seconds")
            if next_bookings
            else min(
                _next_ist_occurrence(hour, minute) for hour, minute in booking_times
            )
        ),
        "next_verify_ist": (
            verify_job.next_run_time.astimezone(IST).isoformat(timespec="seconds")
            if verify_job and verify_job.next_run_time
            else _next_ist_occurrence(DEFAULT_VERIFY_HOUR, DEFAULT_VERIFY_MINUTE)
        ),
    }
