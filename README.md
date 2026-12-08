<div align="center">

<a href="#website-theme--live-3d-ui">
  <img src="./docs/assets/hero-3d-banner.svg" alt="CampusMeal — 3D Clear Liquid Glass Hero Banner" width="100%" />
</a>

<br /><br />

<img src="./static/favicon.svg" alt="CampusMeal Cloche Emblem" width="54" height="54" />

<h1>CampusMeal Auto-Booker ✦ SpaceBasic</h1>

<p>
  <strong>Zero-Trust, Meal-Only Hostel Meal Automation</strong><br />
  Built with an obsidian-midnight <strong>3D Clear Neutral Liquid Glass</strong> interface, post-6:00 PM IST booking sweeps, split-key blind storage, and strict SpaceBasic request isolation.
</p>

<p>
  <img src="https://img.shields.io/badge/Theme-3D_Liquid_Glass-38bdf8?style=for-the-badge&labelColor=050b1f" alt="Theme: 3D Liquid Glass" />
  <img src="https://img.shields.io/badge/Schedule-6%3A15_PM_%E2%80%93_8%3A30_PM_IST-6ee7b7?style=for-the-badge&labelColor=050b1f" alt="Schedule: 6:15 PM to 8:30 PM IST" />
  <img src="https://img.shields.io/badge/Security-Zero--PII_%2B_FORCE_RLS-818cf8?style=for-the-badge&labelColor=050b1f" alt="Security: Zero-PII + FORCE RLS" />
  <img src="https://img.shields.io/badge/Firewall-Meal--Only_API-2dd4bf?style=for-the-badge&labelColor=050b1f" alt="Firewall: Meal-Only API" />
  <img src="https://img.shields.io/badge/Sign--Ups-Invite--Only_Mode-fcd34d?style=for-the-badge&labelColor=050b1f" alt="Sign-Ups: Invite-Only Mode" />
</p>

<p>
  <a href="#website-theme--live-3d-ui">Website Theme</a> ·
  <a href="#automated-daily-schedule-ist">Evening IST Schedule</a> ·
  <a href="#zero-trust-security--meal-only-firewall">3D Security Stack</a> ·
  <a href="#private-access--1-on-1-invites">1-on-1 Invites</a> ·
  <a href="#deploy-247-cloud--docker">Deploy</a> ·
  <a href="#run-locally-windows-powershell">Run Locally</a>
</p>

</div>

---

## Website Theme & Live 3D UI

CampusMeal's frontend ([`static/index.html`](./static/index.html) + [`static/styles.css`](./static/styles.css)) uses a self-hosted **Clear Neutral Liquid Glass** design system (`color-scheme: dark`, evolved from the specification in [`design.md`](./design.md)) with zero external CDNs:

<div align="center">
  <img src="./docs/assets/live-landing.png" alt="CampusMeal Live Website Screenshot — Obsidian Midnight & Clear Liquid Glass UI" width="100%" />
  <br />
  <sub><em>Live screenshot of CampusMeal running on obsidian-midnight gradients, triple flowing horizon waves, specular bevel cards (<code>card-3d</code>), and pearl-white pill actions.</em></sub>
</div>

<br />

<div align="center">
  <img src="./docs/assets/ui-theme-3d.svg" alt="CampusMeal 3D Surface System, Dashboard KPI Cards, Left Drawer & Enrollment Paused Glass Modal" width="100%" />
</div>

### Atmospheric 3D & Glassmorphism Layers

| Layer | Implementation (`static/styles.css`) | Visual Behavior |
| :--- | :--- | :--- |
| **3D Aurora Stage** | `#ambient-3d-stage` (`.aurora-orb-a`, `.aurora-orb-b`) | Dual slow-drifting radial glows (`#38bdf8` cyan-aqua + `#6366f1` indigo) over `#02030a`–`#0a1434`. |
| **Perspective Floor** | `#depth-grid-floor` (`perspective(600px) rotateX(58deg)`) | 3D horizon depth grid (`#2dd4bf` × `#8b5cf6`) revealed beneath the authenticated `/dashboard`. |
| **Horizon Waves** | `#horizon-wave` (`.wave-layer-1..3`) | Triple-layer translucent SVG waves gliding across the lower viewport (`#4f46e5`, `#8ed5ff`, `#2dd4bf`). |
| **Liquid Glass Cards** | `.card-3d`, `.apple-bento`, `.left-drawer`, `.topbar` | Colorless translucent glass (`blur(28px–48px)`) with crisp top specular white bevel rims and deep ambient drop shadows. |
| **Elastic Page Transitions** | `.page-enter` / `.view-leaving` / `.meal-stage` | GPU-composited `transform`/`opacity` cross-glides with custom animated cloche orbit loader (`#meal-stage`). |

---

## Automated Daily Schedule (IST)

All midday checks (`12:30 PM`, `1:05 PM`) and pre-evening runs (`5:00 PM`) have been stopped. Automated runs operate **strictly after 6:00 PM IST** and complete before the **9:00 PM IST** SpaceBasic cutoff.

<div align="center">
  <img src="./docs/assets/schedule-3d-pipeline.svg" alt="Post-6:00 PM IST Automated Meal Booking Cascade" width="100%" />
</div>

| Window (IST) | UTC Cron (`vercel.json`) | Job / Endpoint | Purpose |
| :--- | :--- | :--- | :--- |
| **6:15 PM IST** | `45 12 * * *` | `daily_booking_1815_ist` (`/api/cron/book`) | First post-6 PM pass — restores each active encrypted session and books meals (**Non-Veg → Eggetarian → Veg**). |
| **7:00 PM IST** | `30 13 * * *` | `daily_booking_19_ist` (`/api/cron/book`) | Primary evening pass; already-confirmed meals are skipped cleanly. |
| **7:30 PM IST** | `0 14 * * *` | `daily_booking_1930_ist` (`/api/cron/book`) | Resilient retry sweep in case slots open late or a transient API error occurs. |
| **8:00 PM IST** | `30 14 * * *` | `daily_verify_20_ist` (`/api/cron/verify`) | Confirms `Status: Coming` read-back and auto-books any missing eligible slot. |
| **8:15 PM IST** | `45 14 * * *` | `/api/cron/catchup` | Catch-up run (`scheduled_catchup`) for newly connected accounts without a run yet. |
| **8:30 PM IST** | `0 15 * * *` | `daily_booking_2030_ist` (`/api/cron/book`) | Final pre-9:00 PM sweep across all active eligible accounts. |

- **Residence Rules (applied to tomorrow's meal date):**
  - **V Hostel:** Books selected preferences (`Breakfast`, `Lunch`, `Dinner`) Monday–Sunday.
  - **Day Scholar:** Books `Lunch` only for Monday–Saturday dates (server-enforced).
  - **Outside Hostel / PG:** Books `Lunch` only for Monday–Friday dates (server-enforced).
  - Unclassified legacy accounts are skipped until residence is confirmed.
- **Gentle Rate Pacing & Anti-Burst Protection:** Processes accounts in bounded batches of `MAX_CONCURRENT_RUNS` (default `3`, configurable `1`–`10`) with a 1-second inter-batch delay, transient retry/backoff, `Retry-After` respect, and distributed booking leases so parallel workers never double-book.
- **Consent & Policy Guardrails:** New enrollments require separate acceptance of [Terms & Privacy](./static/terms.html) and [Schedule Policy](./static/schedule-policy.html) plus a matching typed electronic signature. See [Security Details](./static/security.html) for implemented safeguards and limits.

---

## Zero-Trust Security & Meal-Only Firewall

<div align="center">
  <img src="./docs/assets/security-3d-vault.svg" alt="3D Defense-in-Depth Zero-Trust & Meal-Only Firewall Stack" width="100%" />
</div>

### Enforced Meal-Only Technical Guarantee
Every automated run executes inside the app's network-level meal-only firewall ([`app/spacebasic.py`](./app/spacebasic.py)):
- **Allowed Page:** `/module/messmanager/bookings` only.
- **Allowed Reads:** `GET /api/v3/messmanager/*` (plus minimal mess menu shell permissions).
- **Allowed Writes:** `POST /api/v3/messmanager/rsvpmeal` strictly with `Coming` status (`Not Coming` / cancellations are blocked).
- **Blocked at Network Layer:** Student profile details, fee ledgers, Razorpay/Easebuzz embeds, attendance, grades, gate passes, complaints, analytics trackers, logout, and any non-meal mutations.
- **Per-Run Audit Trail:** Every run persists an audited action log visible inside the signed-in student's dashboard.

### Supported One-Time Login Methods
- **Email + Password** · **Mobile No (SMS OTP)** · **Mobile No (WhatsApp OTP)** · **Email OTP**
- Stores an encrypted persistent SpaceBasic session (`storage_state`) so daily runs require zero daily OTPs.
- Existing accounts sign back in with their enrolled identifier and salted-hash dashboard passphrase; secondary email/mobile identifiers can be verified and linked via **Link Sign-In**.

### Hardening & Zero-PII Highlights ([`app/security.py`](./app/security.py), [`app/database.py`](./app/database.py))
- **Split-Key Encryption:** Combines `AES-256-GCM` with `RSA-OAEP` worker key splitting (`WORKER_PUBLIC_KEY_PEM` / `WORKER_PRIVATE_KEY_PEM`) so the web tier alone cannot decrypt stored SpaceBasic sessions.
- **Blind Database Option (`ZERO_PII_MODE`):** HMAC-hashes lookup identifiers (`SERVER_PEPPER`) and scrubs plaintext PII where enabled.
- **PostgreSQL `FORCE ROW LEVEL SECURITY`:** Strict 3-role separation (`campusmeal_app` with `NOBYPASSRLS`, `campusmeal_migrator`, `campusmeal_background`), transaction-local RLS isolation, single-use OTP replay protection, and fixed-query `SECURITY DEFINER` platform count projection.
- **Zero-CDN Strict CSP:** `default-src 'self'; style-src 'self'; font-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` enforced via [`vercel.json`](./vercel.json) and FastAPI middleware.

---

## Private Access & 1-on-1 Invites

When `ALLOW_NEW_ENROLLMENTS` is `false` (default), clicking **Sign Up to CampusMeal** opens the frosted glass **"New Enrollments Stopped"** modal while allowing all enrolled users to sign in and keeping scheduled meal bookings active.

To invite **one friend or roommate** manually without opening public sign-ups:

```powershell
# Generate a single-use 24h invite URL (optionally locked to one mobile/email)
.\.venv\Scripts\python.exe scripts/create_invite.py --for 9876543210 --hours 24
```

Signed-in booking admins (`BOOKING_CONTROL_ADMIN_IDENTIFIERS`) can also generate single-use **1-on-1 Enrollment Invite** links directly inside the dashboard UI (`?invite=<token>` unlocks enrollment for one account and expires right after sign-up).

---

## Run Locally (Windows PowerShell)

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then open [`http://127.0.0.1:8000`](http://127.0.0.1:8000) in your browser.

### Run Verification & Tests

```powershell
.\.venv\Scripts\python.exe -m compileall -q app scripts tests
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Deploy 24/7 (Cloud / Docker)

> **Why not Netlify alone?** Netlify only serves static assets and short-lived functions—it cannot run the persistent Python FastAPI backend, database migrations, or evening IST scheduler. Deploy using **Render**, **Vercel + PostgreSQL**, **Railway / Docker**, or **GitHub Actions webhook crons**.

<details>
<summary><strong>Option A: Render (Blueprint via <code>render.yaml</code>)</strong></summary>

1. Open [Render](https://render.com) → **New +** → **Blueprint** (or **Web Service** → Docker) and connect `ganeshkumarchalla/mealbookingautomator`.
2. Render builds [`Dockerfile`](./Dockerfile) using [`render.yaml`](./render.yaml) (persistent disk at `/data`, `/api/health` check, auto-generated `ENCRYPTION_MASTER_KEY`).
3. Your glassmorphic frontend and evening IST scheduler run live on one `.onrender.com` origin.

</details>

<details>
<summary><strong>Option B: Railway / Hardened Docker</strong></summary>

```bash
docker build -t campusmeal-autobooker .
docker run -d \
  -p 127.0.0.1:8000:8000 \
  -v campusmeal_data:/data \
  -e ENCRYPTION_MASTER_KEY="$(openssl rand -hex 32)" \
  campusmeal-autobooker
```

See [`docker-compose.hardened.yml`](./docker-compose.hardened.yml) and [`deploy/vps-hardening.sh`](./deploy/vps-hardening.sh) for hardened Redis/VPS deployment. Put a TLS reverse proxy in front of port `8000` before exposing over a network.

</details>

<details>
<summary><strong>Option C: Vercel Serverless + PostgreSQL Row-Level Security (RLS)</strong></summary>

Vercel's filesystem is ephemeral; production deployments must configure a persistent PostgreSQL database with separate **app**, **migration**, and **background** roles. Startup applies migrations via `DATABASE_MIGRATION_URL` and refuses to serve traffic unless `DATABASE_APP_URL` (or `DATABASE_URL`) connects as the non-owner `NOBYPASSRLS` role.

```sql
CREATE ROLE campusmeal_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT NOBYPASSRLS PASSWORD '<set securely>';
CREATE ROLE campusmeal_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT BYPASSRLS PASSWORD '<set securely>';
CREATE ROLE campusmeal_background LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT BYPASSRLS PASSWORD '<set securely>';

GRANT CONNECT ON DATABASE <database_name>
    TO campusmeal_app, campusmeal_migrator, campusmeal_background;
GRANT USAGE ON SCHEMA public TO campusmeal_app, campusmeal_background;
GRANT USAGE, CREATE ON SCHEMA public TO campusmeal_migrator;
```

For existing tables, transfer ownership to `campusmeal_migrator` before startup:

```sql
ALTER TABLE public.students OWNER TO campusmeal_migrator;
ALTER TABLE public.booking_runs OWNER TO campusmeal_migrator;
ALTER TABLE public.student_login_aliases OWNER TO campusmeal_migrator;
ALTER TABLE public.booking_locks OWNER TO campusmeal_migrator;
ALTER TABLE public.consumed_otp_jtis OWNER TO campusmeal_migrator;
ALTER SEQUENCE public.students_id_seq OWNER TO campusmeal_migrator;
ALTER SEQUENCE public.booking_runs_id_seq OWNER TO campusmeal_migrator;
```

| Environment Variable | Purpose |
| :--- | :--- |
| `DATABASE_APP_URL` | Preferred non-owner PostgreSQL DSN for `campusmeal_app` (`NOBYPASSRLS`). |
| `DATABASE_URL` | Fallback PostgreSQL DSN for `campusmeal_app` when `DATABASE_APP_URL` is unset. |
| `DATABASE_MIGRATION_URL` | Separate DSN for `campusmeal_migrator` (schema + RLS migrations). |
| `DATABASE_BACKGROUND_URL` | Separate DSN for `campusmeal_background` (scheduled evening batch runs). |
| `ENCRYPTION_MASTER_KEY` | 64-hex-character (32-byte) master key. Keep backed up; rotating breaks saved sessions. |
| `SERVER_PEPPER` | Server-side HMAC pepper for blind lookup hashes (`ZERO_PII_MODE`). |
| `ALLOW_NEW_ENROLLMENTS` | Set `false` (default) for invite-only mode; `true` for open sign-ups. |
| `MAX_CONCURRENT_RUNS` | Concurrent student bookings per batch (`1`–`10`, default `3`). |
| `BOOKING_CONTROL_ADMIN_IDENTIFIERS` | Comma-separated verified identifiers allowed admin booking controls & UI invites. |
| `DATABASE_APP_ROLE` / `_MIGRATION_ROLE` / `_BACKGROUND_ROLE` | Role names matching DSN users (`campusmeal_app`, `campusmeal_migrator`, `campusmeal_background`). |

</details>

<details>
<summary><strong>Option D: GitHub Actions Webhook Scheduler & Netlify Frontend Proxy</strong></summary>

- **GitHub Actions ([`.github/workflows/daily-booking.yml`](./.github/workflows/daily-booking.yml)):** Prefer webhook mode by setting `CRON_SECRET` identically in GitHub Actions Secrets and your host's Production env (plus optional `APP_BASE_URL`). Never put `DATABASE_MIGRATION_URL` in GitHub Actions.
- **Netlify Static Proxy ([`netlify.toml`](./netlify.toml)):** Publishes `static/` cleanly and can proxy `/api/*` to a Render/Railway backend.

</details>

---

<div align="center">
  <sub>Crafted in Clear Neutral Liquid Glass · <a href="./design.md">UI Design Spec</a> · <a href="./static/security.html">Security Notice</a> · <a href="./static/schedule-policy.html">Schedule Policy</a></sub>
</div>
