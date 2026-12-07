"""Generate a single-use 1-on-1 enrollment invite link while public signups are paused."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import normalize_login_alias
from app.security import compute_anon_id, create_enrollment_invite


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a single-use 1-on-1 enrollment link.")
    parser.add_argument(
        "--for",
        dest="identifier",
        default="",
        help="Optional student mobile number or email to lock this invite to one person.",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=24,
        help="Validity window in hours (1–168, default 24).",
    )
    parser.add_argument(
        "--base-url",
        default="https://automateyourmeals.in",
        help="Site origin for the printable URL.",
    )
    args = parser.parse_args()
    ident_hash = ""
    if args.identifier.strip():
        alias = normalize_login_alias(args.identifier.strip())
        if not alias or len(alias) < 5:
            raise SystemExit("Error: invalid email or mobile number.")
        ident_hash = compute_anon_id(alias)
    token, _ = create_enrollment_invite(identifier_hash=ident_hash, expires_hours=args.hours)
    print(f"{args.base_url.rstrip('/')}/connect?invite={token}")


if __name__ == "__main__":
    main()
