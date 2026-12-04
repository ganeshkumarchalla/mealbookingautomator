"""Published policy versions and consent validation."""

TERMS_VERSION = "terms-2026-12-04-v1"
SCHEDULE_POLICY_VERSION = "schedule-2026-12-04-v1"
POLICY_GRANDFATHER_CUTOFF = "2026-12-04T17:15:00+05:30"


def has_current_policy_acceptance(student: dict) -> bool:
    return bool(
        student.get("terms_accepted_at")
        and student.get("terms_version") == TERMS_VERSION
        and student.get("schedule_policy_accepted_at")
        and student.get("schedule_policy_version") == SCHEDULE_POLICY_VERSION
    )


def has_grandfathered_policy_access(student: dict) -> bool:
    return bool(
        student.get("grandfathered_terms_version") == TERMS_VERSION
        and student.get("grandfathered_schedule_policy_version")
        == SCHEDULE_POLICY_VERSION
        and not student.get("terms_accepted_at")
        and not student.get("schedule_policy_accepted_at")
    )


def has_booking_policy_authorization(student: dict) -> bool:
    return has_current_policy_acceptance(student) or has_grandfathered_policy_access(student)
