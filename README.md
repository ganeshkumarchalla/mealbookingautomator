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
- **7:00 PM IST:** Restores each active student's encrypted session, books **Breakfast, Lunch, and Dinner** (prioritizing **Non-Veg → Eggetarian → Veg**), and refreshes the saved session.
- **8:00 PM IST:** Runs a second verification pass to confirm `Status: Coming` and automatically book any unbooked slot before the 9:30 PM cutoff.
- Residence type is required at enrollment: **V Hostel**, **Day Scholar**, or **Outside Hostel / PG**. Day Scholars and Outside Hostel / PG residents can book **lunch only Monday–Saturday** and are skipped on Sundays; V Hostel residents follow their selected meal preferences, including Sunday. The server enforces this for scheduled and manual runs, regardless of submitted meal preferences. Unclassified legacy accounts are skipped until their residence is confirmed, and users cannot change the classification through preferences.
- Members are processed in a bounded parallel worker pool (`MAX_CONCURRENT_RUNS`, default `10`, allowed `1`–`100`) to reduce booking delays without creating an unbounded request burst. Booking leases prevent overlapping runs from booking the same member twice across app processes.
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

### GitHub Actions scheduled booking

The scheduled workflow requires either the recommended webhook secret or direct database credentials. For webhook mode, configure the same strong, randomly generated `CRON_SECRET` in the GitHub repository's Actions secrets and the Vercel project's Production environment, then redeploy Vercel. Set `APP_BASE_URL` as a GitHub Actions secret only if the default production URL is not correct. Never paste secrets into source control, logs, or chat.

Direct mode requires both `DATABASE_URL` and `ENCRYPTION_MASTER_KEY` as GitHub Actions secrets. Prefer webhook mode because it does not expose database credentials or the encryption key to the workflow runner. The workflow intentionally fails when neither mode is configured; do not suppress that failure, since scheduled booking would otherwise silently stop.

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
