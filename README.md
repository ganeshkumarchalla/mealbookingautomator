# CampusMeal Auto-Booker (SpaceBasic)

A multi-student web platform that lets university students connect their SpaceBasic account **once** and automates daily hostel meal booking on `https://portal.spacebasic.com`.

## Supported SpaceBasic Login Methods & One-Time Connection
- **Email + Password:** Verifies login and stores an encrypted persistent session (`storage_state`) and encrypted fallback credentials. SpaceBasic can still expire or revoke sessions.
- **Mobile No (SMS OTP):** Two-step in-app OTP verification (`SMS`), saving an encrypted persistent browser session so no daily OTP is needed.
- **Mobile No (WhatsApp OTP):** Two-step in-app OTP verification (`WhatsApp`), saving an encrypted persistent browser session.
- **Email OTP:** Two-step in-app Email OTP verification, saving an encrypted persistent browser session.

## Enforced Meal-Only Technical Guarantee
Automated runs use the SpaceBasic meal APIs through the app's meal-only request firewall:
- **Allowed Page:** `/module/messmanager/bookings` only.
- **Allowed Reads:** `GET /api/v3/messmanager/*` (and minimal mess shell menu/permissions).
- **Allowed Writes:** `POST /api/v3/messmanager/rsvpmeal` (strictly `Coming` bookings; `Not Coming`/cancellations are blocked).
- **Blocked at Network Layer:** Profile details, fees, payments, Razorpay/Easebuzz embeds, analytics trackers, gate pass, hostel room, attendance, grades, complaints, logout, and any other SpaceBasic modules or mutations.
- Every run records a firewall audit trail visible in the student's dashboard. The app stores sessions and fallback credentials encrypted in its persistent server database; it does not put SpaceBasic passwords in browser storage or create a separate browser profile.

## Automated Daily Schedule (IST)
- **12:30 PM IST:** Restores each active student's encrypted session and books their enabled meals (prioritizing **Non-Veg → Eggetarian → Veg**).
- **1:05 PM IST:** Retries the full active-student batch in case bookings open after the first attempt. Already-confirmed meals are not submitted again.
- **5:00 PM IST:** Runs an additional booking pass for eligible active students.
- **7:00 PM IST:** Restores each active student's encrypted session, books **Breakfast, Lunch, and Dinner** (prioritizing **Non-Veg → Eggetarian → Veg**), and refreshes the saved session.
- **8:00 PM IST:** Runs a second verification pass to confirm `Status: Coming` and automatically book any unbooked slot before the 9:30 PM cutoff.
- Residence type is required at enrollment: **V Hostel**, **Day Scholar**, or **Outside Hostel / PG**. Schedule rules apply to the meal date, which is tomorrow for each run. Day Scholars get lunch for Monday–Saturday dates; Outside Hostel / PG gets lunch for Monday–Friday dates. A run whose meal date is a weekend is skipped, while a Sunday run may book Monday lunch. Only lunch is enabled for both groups; the server enforces this regardless of submitted preferences. V Hostel residents follow their selected meal preferences, including Sunday. Unclassified legacy accounts are skipped until their residence is confirmed.
- Members are processed in sequential batches of at most `MAX_CONCURRENT_RUNS` at once (default `5`, allowed `1`–`10`), with a one-second pause between batches. The SpaceBasic client retries transient failures, honors short `Retry-After` delays for rate limits, and defers longer throttles to a later scheduled pass. Booking leases prevent overlapping runs from booking the same member twice across app processes.
- Booking confirmations are read back from SpaceBasic and saved in booking history. SpaceBasic controls whether and when its own SMS confirmation is sent after an accepted RSVP; this app does not have a separate supported SMS-send API and cannot force or guarantee carrier delivery.
- New enrollment requires separate acceptance of the [Terms & Privacy](./static/terms.html) and [Schedule Policy](./static/schedule-policy.html), plus a typed full-name electronic signature matching the enrolled name. Accounts enrolled before this version continue under their previously recorded booking authorization; that grandfathered status is not falsely recorded as acceptance of the new documents. Future policy versions can require renewed consent. See [Security Details](./static/security.html) for implemented safeguards and their limitations.

## Run Locally (Windows PowerShell)

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000` in your browser.

## Deploy 24/7 (Cloud / Docker — Recommended)

> **Why not Netlify alone?** Netlify only serves static files and short-lived functions—it cannot run the persistent Python FastAPI server, Playwright browser, SQLite database, or the daily IST booking and verification scheduler. Deploy the backend using **Render**, **Railway**, or **Docker** below.

### Option A: Render (Blueprint via `render.yaml`)
1. Go to [Render](https://render.com) → **New +** → **Blueprint** (or **Web Service** → Docker) and connect `ganeshkumarchalla/mealbookingautomator`.
2. Render automatically uses `Dockerfile` + `render.yaml` (persistent disk at `/data`, health check `/api/health`, `ENCRYPTION_MASTER_KEY` auto-generated).
3. Your full website and daily IST booking scheduler will be live on a single `.onrender.com` URL.

### Keep enrolled accounts and credentials available

- Use a persistent disk mounted at `/data` (as configured in `render.yaml`) or a managed PostgreSQL database. Do not deploy the database on an ephemeral filesystem: accounts, booking history, and the local encryption key must survive restarts and redeploys.
- Keep `ENCRYPTION_MASTER_KEY` stable and backed up securely. Losing or changing it makes saved SpaceBasic sessions and credentials unreadable. The app now refuses to replace a damaged local key automatically.
- Back up the database and encryption key together, and test restoring both. For SQLite, stop writes or use SQLite's online backup mechanism so the database and its WAL are captured consistently.
- Existing accounts can sign back in with their enrolled email/mobile number and dashboard passphrase. Passphrases are stored as salted hashes; SpaceBasic credentials and sessions are encrypted separately.
- To use both an email and mobile number for one account, sign in, open **Link another sign-in**, request an OTP for the second identifier, confirm the dashboard passphrase, and verify it resolves to the same SpaceBasic user and tenant. If the identifiers are in duplicate CampusMeal profiles, both passphrases must match; booking history is retained in the primary profile and the secondary row is archived rather than deleted.

Vercel's function filesystem is temporary. Vercel deployments need a persistent PostgreSQL `DATABASE_URL`; without it, enrollment data can disappear between invocations. The Render blueprint in this repository is already configured with a persistent disk.

### PostgreSQL role and RLS setup

PostgreSQL deployments must use separate application, migration, and background roles.
The application startup will apply schema changes through `DATABASE_MIGRATION_URL`, then
refuse to serve database requests unless `DATABASE_APP_URL` (or `DATABASE_URL` when the
app-specific override is absent) authenticates as the configured
non-owner application role with `NOBYPASSRLS`. Do not reuse one URL for multiple roles.
Use `DATABASE_APP_URL` when a hosting integration manages `DATABASE_URL` and its value
cannot be changed to the application role.
The migration role owns the application tables and has `BYPASSRLS`; the background role
has `BYPASSRLS` and is used only by scheduled all-student batches.
Normal API requests use transaction-local RLS context and cannot select or mutate other
students' rows. Login lookup is limited to the submitted normalized identifier, enrollment
inserts are limited to that verified identifier, and the OTP replay table is available only
to the single-use OTP-consumption operation. There is no cross-tenant policy for the
application role. The one public cross-account projection (platform totals) is exposed
through a migration-owned, fixed-query `SECURITY DEFINER` function returning only four
counts; the application role has no direct cross-tenant row access from that exception.
Login and OTP throttling uses atomic database-backed counters shared across app
instances. Bucket identifiers are HMACed with a dedicated derived key, and expired
counters are pruned after 24 hours.

Have the database operator create these roles (replace the database name and set passwords
through the provider's secure database console; never put a real password in a SQL file,
repository, terminal transcript, or chat):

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

For an existing database, transfer ownership of the five application tables and their
serial sequences to `campusmeal_migrator` before starting the application. Run the
following as the current object owner or database administrator:

```sql
ALTER TABLE public.students OWNER TO campusmeal_migrator;
ALTER TABLE public.booking_runs OWNER TO campusmeal_migrator;
ALTER TABLE public.student_login_aliases OWNER TO campusmeal_migrator;
ALTER TABLE public.booking_locks OWNER TO campusmeal_migrator;
ALTER TABLE public.consumed_otp_jtis OWNER TO campusmeal_migrator;
ALTER SEQUENCE public.students_id_seq OWNER TO campusmeal_migrator;
ALTER SEQUENCE public.booking_runs_id_seq OWNER TO campusmeal_migrator;
```

The migration applies `ENABLE` and `FORCE ROW LEVEL SECURITY`, installs identifier- and
student-scoped policies, grants the application role scoped table/sequence access, and
grants the background role its separate batch table/sequence access. Configure
these **server-side environment variables** on the app host:

| Variable | Required value |
| --- | --- |
| `DATABASE_APP_URL` | Optional preferred PostgreSQL DSN for `campusmeal_app`; takes precedence over integration-managed runtime aliases. |
| `DATABASE_URL` | PostgreSQL DSN for `campusmeal_app` when `DATABASE_APP_URL` is unset (also accepts `POSTGRES_URL` or `POSTGRES_PRISMA_URL` as runtime aliases). |
| `DATABASE_MIGRATION_URL` | Separate PostgreSQL DSN for `campusmeal_migrator`. Required for automatic schema setup/migrations. |
| `DATABASE_BACKGROUND_URL` | Separate PostgreSQL DSN for `campusmeal_background`. Required for scheduled all-student batches. |
| `BOOKING_CONTROL_ADMIN_IDENTIFIERS` | Comma-separated verified email/mobile identifiers allowed to stop or resume tomorrow's Day Scholar and Outside Hostel / PG bookings. Keep this server-side; the control is hidden and rejected for all other accounts. |
| `DATABASE_APP_ROLE` | `campusmeal_app` (default; must match the runtime DSN user and policy target). |
| `DATABASE_MIGRATION_ROLE` | `campusmeal_migrator` (default; must match the migration DSN user). |
| `DATABASE_BACKGROUND_ROLE` | `campusmeal_background` (default; must match the background DSN user). |

Use each role's actual DSN only in the hosting provider's secret/environment manager.
For GitHub Actions **direct mode**, set `DATABASE_APP_URL` (or `DATABASE_URL`) to the non-owner app DSN,
`DATABASE_BACKGROUND_URL` to the background DSN, and `ENCRYPTION_MASTER_KEY` as Actions
secrets. Prefer webhook mode: GitHub needs only `CRON_SECRET`; the app host still needs
all three PostgreSQL URLs. Do not add migration credentials to GitHub Actions. Existing
deployments still using the database-owner URL must be migrated and have their runtime
environment changed by an operator before the new application version can run; this
change does not perform that production operation.

### GitHub Actions scheduled booking

The scheduled workflow requires either the recommended webhook secret or direct database credentials. For webhook mode, configure the same strong, randomly generated `CRON_SECRET` in the GitHub repository's Actions secrets and the Vercel project's Production environment, then redeploy Vercel. Set `APP_BASE_URL` as a GitHub Actions secret only if the default production URL is not correct. Never paste secrets into source control, logs, or chat.

Direct mode requires `DATABASE_URL`, `DATABASE_BACKGROUND_URL`, and `ENCRYPTION_MASTER_KEY` as GitHub Actions secrets. Prefer webhook mode because it does not expose database credentials or the encryption key to the workflow runner. The workflow intentionally fails when neither mode is configured; do not suppress that failure, since scheduled booking would otherwise silently stop.

### Option B: Railway / Docker
```bash
docker build -t campusmeal-autobooker .
docker run -d \
  -p 127.0.0.1:8000:8000 \
  -v campusmeal_data:/data \
  -e ENCRYPTION_MASTER_KEY="$(openssl rand -hex 32)" \
  campusmeal-autobooker
```

The Docker example binds the app to localhost. Put it behind a TLS reverse proxy before allowing access from other devices or the internet; the app server itself serves HTTP and does not terminate TLS.

### Option C: Netlify Frontend + Render/Railway Backend
`netlify.toml` is included so Netlify publishes `static/` cleanly instead of 404. After deploying the backend on Render or Railway, uncomment the `/api/*` proxy block in `netlify.toml` with your backend URL and redeploy Netlify.

## Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
