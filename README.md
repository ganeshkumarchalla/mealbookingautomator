# CampusMeal Auto-Booker (SpaceBasic)

A multi-student web platform that lets university students connect their SpaceBasic account **once** and automates daily hostel meal booking on `https://portal.spacebasic.com`.

## Supported SpaceBasic Login Methods & One-Time Connection
- **Email + Password:** Verifies login and stores both an encrypted persistent session (`storage_state`) and encrypted fallback credentials so it stays connected indefinitely.
- **Mobile No (SMS OTP):** Two-step in-app OTP verification (`SMS`), saving an encrypted persistent browser session so no daily OTP is needed.
- **Mobile No (WhatsApp OTP):** Two-step in-app OTP verification (`WhatsApp`), saving an encrypted persistent browser session.
- **Email OTP:** Two-step in-app Email OTP verification, saving an encrypted persistent browser session.

## Enforced Meal-Only Technical Guarantee
Every automated run executes inside a Playwright `MealOnlyFirewall` network & navigation sandbox:
- **Allowed Page:** `/module/messmanager/bookings` only.
- **Allowed Reads:** `GET /api/v3/messmanager/*` (and minimal mess shell menu/permissions).
- **Allowed Writes:** `POST /api/v3/messmanager/rsvpmeal` (strictly `Coming` bookings; `Not Coming`/cancellations are blocked).
- **Blocked at Network Layer:** Profile details, fees, payments, Razorpay/Easebuzz embeds, analytics trackers, gate pass, hostel room, attendance, grades, complaints, logout, and any other SpaceBasic modules or mutations.
- Every run records a live firewall audit trail visible in the student's dashboard.

## Automated Daily Schedule (IST)
- **7:00 PM IST:** Restores each active student's encrypted session, books **Breakfast, Lunch, and Dinner** (prioritizing **Non-Veg → Eggetarian → Veg**), and refreshes the saved session.
- **8:00 PM IST:** Runs a second verification pass to confirm `Status: Coming` and automatically book any unbooked slot before the 9:30 PM cutoff.

## Run Locally (Windows PowerShell)

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000` in your browser.

## Deploy 24/7 (Cloud / Docker — Recommended)

> **Why not Netlify alone?** Netlify only serves static files and short-lived functions—it cannot run the persistent Python FastAPI server, Playwright browser, SQLite database, or the 7:00 PM / 8:00 PM IST daily scheduler. Deploy the backend using **Render**, **Railway**, or **Docker** below.

### Option A: Render (Blueprint via `render.yaml`)
1. Go to [Render](https://render.com) → **New +** → **Blueprint** (or **Web Service** → Docker) and connect `ganeshkumarchalla/mealbookingautomator`.
2. Render automatically uses `Dockerfile` + `render.yaml` (persistent disk at `/data`, health check `/api/health`, `ENCRYPTION_MASTER_KEY` auto-generated).
3. Your full website + 7:00 PM IST scheduler will be live on a single `.onrender.com` URL.

### Option B: Railway / Docker
```bash
docker build -t campusmeal-autobooker .
docker run -d \
  -p 8000:8000 \
  -v campusmeal_data:/data \
  -e ENCRYPTION_MASTER_KEY="$(openssl rand -hex 32)" \
  campusmeal-autobooker
```

### Option C: Netlify Frontend + Render/Railway Backend
`netlify.toml` is included so Netlify publishes `static/` cleanly instead of 404. After deploying the backend on Render or Railway, uncomment the `/api/*` proxy block in `netlify.toml` with your backend URL and redeploy Netlify.

## Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
