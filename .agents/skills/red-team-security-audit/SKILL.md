---
name: red-team-security-audit
description: Adversarial offensive-mindset defensive security audit of the CampusMeal Auto-Booker codebase, focusing on auth/account-takeover, edge/WAF bypasses, rate-limit spoofing, SQL/RLS hardening, XSS/CSP, and Meal-Only Sandbox escapes.
---

# Red-Team Security Audit Checklist (Authorized Local Codebase)

When invoked on `spacebasic-meal-autobooker`, inspect the codebase adversarially:

1. **Path Normalization & WAF Bypasses (`app/main.py`, `vercel.json`)**
   - Check uppercase/URL-encoded/dot-segment/double-slash probe variants (`///.env`, `/%2eenv`, `/wp-admin/`).
2. **Edge Header Spoofing (`app/main.py`)**
   - Audit trust boundaries for `X-Vercel-Forwarded-For`, `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`, and `X-Forwarded-Proto`. Ensure untrusted clients cannot trivially spoof rate-limiter keys if a proxy overwrites vs appends headers.
3. **Authentication, OTP & Account Merging (`app/main.py`, `app/database.py`, `app/spacebasic.py`)**
   - Audit session invalidation on password/credential changes or logout/delete, OTP replay/brute-force resistance, and `merge_student_accounts` authorization.
4. **Database & Secrets (`app/database.py`, `app/security.py`, `app/config.py`)**
   - Verify parameterized SQL, PostgreSQL RLS + `REVOKE ALL ... FROM PUBLIC`, TLS 1.2+, `statement_timeout`, and HKDF/AES-GCM key separation.
5. **Client XSS, CSP & Sandbox (`static/app.js`, `app/spacebasic.py`)**
   - Audit all `innerHTML` sinks, `Content-Security-Policy`, and `evaluate_meal_only_request` URL validation.
