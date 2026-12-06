# CampusMeal — Website Design & UI Specification

This document describes the live visual design system, 3D atmospheric glass architecture, responsive layout, security-hardened interactive components, and route structure implemented across [static/index.html](static/index.html), [static/styles.css](static/styles.css), [static/app.js](static/app.js), [static/policy.css](static/policy.css), and [static/favicon.svg](static/favicon.svg).

---

## 1. Visual Direction & CSP-Safe Architecture

- **Product:** CampusMeal (*"Automate Your Meals | SpaceBasic Meal Booking"*)
- **Aesthetic System:** **Clear Neutral Liquid Glass** (`color-scheme: dark`, evolved via Stitch MCP `Abyssal Sapphire Glass` design system) built over deep obsidian-midnight gradients (`#02030A -> #0A1434 -> #02040C`), colorless frosted-crystal cards (`.card-3d` `blur(44px)`, `.apple-bento` `blur(48px)`, `.left-drawer` `blur(50px)` using subtle neutral `rgba(255, 255, 255, 0.015–0.075)` translucency with crisp white specular bevels—zero color dye baked onto card fills), smoked neutral `.well-3d` & form inputs (`blur(18px–24px)`), frosted pearl-white `.btn-primary` pills + smoked-glass `.btn-secondary` pills, and flowing backdrop horizon waves.
- **Zero-CDN Strict CSP Compliance:** All styling, animations, SVG icons, and scripts are 100% self-hosted inside `/static/` (no external CDN scripts, no Google Font fetches, no inline `<script>` or `onclick=` handlers, no inline `style=` attributes), preserving `default-src 'self'; style-src 'self'; font-src 'self'; script-src 'self'`.
- **Humanist Typography & Numerals:** Uses crisp proportional sans-serif typography (`system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif`) across all copy and numbers, applying `font-variant-numeric: tabular-nums` for clean vertical alignment without monospace digits.

---

## 2. Design Tokens (`static/styles.css` `:root`)

| Token | Value | Role |
| :--- | :--- | :--- |
| `--primary` | `#8ed5ff` | Primary button fill, active tabs, focus accents |
| `--on-primary` | `#00354a` | High-contrast ink on primary pills |
| `--primary-container` | `#38bdf8` | Primary hover & checkbox accents |
| `--secondary-container` | `#162952` | Status & identifier chips |
| `--on-secondary-container` | `#c7d7f4` | Secondary chip ink |
| `--background` | `#02050e` | Abyss canvas background |
| `--surface` | `#040814` | Header translucent base |
| `--surface-container-lowest` | `#02050e` | Inputs & segmented pill wells |
| `--surface-container-low` | `#081126` | Subtle hover rows |
| `--surface-container` | `#0d1834` | Card dark stop |
| `--surface-container-high` | `#132247` | Secondary pill controls, active menu items |
| `--on-surface` | `#eef4ff` | Primary text |
| `--on-surface-variant` | `#a8bbe0` | Muted captions & inactive tabs |
| `--outline` | `#6e85b0` | Focused hover outlines |
| `--outline-variant` | `#1e335e` | Hairline borders & ledger dividers |
| `--success` / `--on-success` | `#6ee7b7` / `#022c22` | `Active`, `Booked`, status dot |
| `--warning` / `--on-warning` | `#fcd34d` / `#451a03` | `Paused` pill |
| `--error` / `--on-error` | `#fca5a5` / `#450a0a` | Error banners & Delete Account actions |

---

## 3. 3D Atmospheric Layers & Transitions

- **3D Aurora Stage (`#ambient-3d-stage`):**
  - `.aurora-orb-a` (`22s`) & `.aurora-orb-b` (`26s`): Dual steady-hue blurred radial gradients (cyan-aqua and indigo-cyan, gently drifting position without color cycling or cursor tracking).
- **View-Specific Depth Layers:**
  - `.depth-grid-floor`: `perspective(600px) rotateX(58deg)` bottom horizon grid revealed on `/dashboard`.
  - `.horizon-wave`: Slow-gliding curved SVG wave backdrop shown beneath all pages.
- **Transparent Frosted Depth:** `.card-3d` (`blur(44px)`), `.apple-bento` (`blur(48px)`), `.left-drawer` (`blur(50px)`), and `.topbar` (`blur(40px)`) render as pure neutral clear frosted glass above flowing `.horizon-wave` curves and steady aurora orbs.
- **Simultaneous Smooth Cross-Glide (`view-leaving` / `panel-leaving` + `page-enter`):** Route changes (`/dashboard` <-> `/profile`, `/` <-> `/connect` <-> `/signin`), dashboard subviews (`Overview` <-> `Booking History`), and profile tabs cross-glide simultaneously (`200ms` fade-out overlapped cleanly with `380ms` elastic spring entry, pure GPU `transform`/`opacity` with zero blank frame or `backdrop-filter` flicker).
- **Reduced Motion:** `@media (prefers-reduced-motion: reduce)` disables ambient drift, waves, perspective glow, drawer slide-in, and `.page-enter`/`.page-exit`/`.view-leaving`/`.panel-leaving` transitions.

---

## 4. Navigation Shell & Page Views

### Global Sticky Topbar (`.topbar`)
- **Left:** `#left-menu-toggle` hamburger drawer trigger (when signed in) + Cloche emblem badge & `CampusMeal` home link (`#brand-home-link`).
- **Right:** Live `#enrolled-count-pill` (shown **only** on the landing hub `/` prior to sign-in, displaying user icon + numeric count only), `#topbar-signin-btn` (when logged out on landing/subpages), and `#logout-btn` icon button (when signed in; Profile & Settings lives inside `#left-menu-drawer`).

### Left Slide-Out Menu Drawer (`#left-menu-drawer`, `#left-menu-backdrop`)
Full-height (`100dvh` top-to-bottom), slim (`256px` max width) frosted-glass slide drawer (`blur(44px) saturate(210%)`, translucent sapphire gradient fills, inner specular ice-blue rim, `0.14` subtle backdrop dim so the rest of the page stays bright and open, `Escape` & backdrop-click dismissible) containing **Overview** (`/dashboard`), **Booking History** (switches dashboard to dedicated Booking History panel), **Profile & Settings** (`/profile/details`), and **SpaceBasic Link** (`/profile/link`). The sticky `.topbar` shares sleek low-profile frosted sapphire glassmorphism (`blur(32px) saturate(195%)`).

### SPA Views (`static/app.js`)
1. **Landing Hub (`/` — `#landing-view`):** Clean centered 2-column split with `"Automate every meal."` hero copy and `"New Account?"` `card-3d` launcher (`Sign Up to CampusMeal` + `Sign In to Dashboard`).
2. **Connect SpaceBasic (`/connect` — `#connect-view`):** Centered `max-w-3xl` 3-card `.apple-bento` wizard:
   - **1. Verify OTP:** `10 min window` badge (`#otp-timer-badge`), 3-method segmented pill (`SMS`, `WhatsApp`, `Email`), identifier + `Send OTP`, OTP input.
   - **2. Profile & Residence:** Full Name, Residence selector (`V Hostel`, `Day Scholar`, `Outside Hostel / PG`), Dashboard Passphrase with `Show`/`Hide`.
   - **3. Daily Meals:** 3-column `.checkbox-tile` toggles (locked cleanly to Lunch-only for `Day Scholar` & `Outside Hostel / PG`), Diet Priority, `8:00 PM IST evening check`, policy document links, mandatory Terms & Schedule Policy consent boxes, matching Electronic Signature input, and `Connect & Start Auto-Booking`.
3. **Sign In (`/signin` — `#signin-view`) & Reset Passphrase (`/forgot` — `#forgot-view`):** Centered `448px` `card-3d` forms (`Welcome back`, `"Forgot it?"` inline shortcut, `Show`/`Hide` passphrase toggles, segmented 3-channel OTP reset).
4. **Student Dashboard (`/dashboard` — `#dashboard-section`):**
   - Policy acceptance banners (`#policy-grandfathered-notice`, `#policy-consent-card`).
   - **Command Header (`.dash-header`):** Name, `Active`/`Paused` badge (plus `Reconnect Required` badge shown only if session expires), `Residence: ...` subtitle, `Run Booking Now`, and `Pause/Resume Auto-Booking`.
   - **2-Tile 3D KPI Row (`.kpi-grid`):** `Upcoming Booking` (selected meals + next IST window) and `Food Preference` (diet preference chain + meal/check scope).
   - **Holiday Booking Control (`#holiday-stop-card`)** & **Optional Reconnect OTP (`#reconnect-card`)**.
   - **Meal Preferences (`#meal-preferences`):** Left `.well-3d` divided checkbox list (`Breakfast`, `Lunch`, `Dinner`) + right Diet Priority & `8:00 PM IST evening check` option.
   - **Dedicated Booking History (`#booking-history`):** Hidden on the Dashboard Overview (`Overview` view shows command header, 2 KPIs, and Meal Preferences); selecting **Booking History** in the Left Menu Drawer switches cleanly to `#booking-history` (`"Your recent meal confirmations."`) with `#refresh-runs-btn`, `"← Overview"`, and ledger rows (`Booked` pills).
5. **Profile & Settings (`/profile/{details,link,settings,security}` — `#profile-section`):**
   - Sub-header (`← Dashboard / Profile` + status pill).
   - Desktop 2-column split (`.profile-layout`): **left vertical tab menu** (`Details`, `Link Sign-In`, `Meal Settings`, `Security`; horizontal scrollable pill row on mobile) paired with **right divided cards**:
     - `Details`: Editable Full Name, read-only Residence box, masked Primary SpaceBasic Account, and Linked Identifiers chip card.
     - `Link Sign-In`: Method selector + identifier + OTP + passphrase verification.
     - `Meal Settings`: Residence Type change with inline enrolled-account OTP challenge, `.well-3d` meal rows, Diet Priority, 8 PM toggle.
     - `Security`: Update Passphrase card + Reconnect shortcut, and **Delete Account** card requiring **both** current dashboard passphrase and single-use SpaceBasic OTP (`purpose="delete_account"`).

---

## 5. Responsive Behavior & Policy Reader Pages

- **Breakpoints:** `<= 900px` collapses Landing Hub split & Profile sidebar to stacked single-column/horizontal bar; `<= 680px` stacks KPIs, meal preference splits, and OTP rows while enforcing `font-size: 16px` on inputs (preventing mobile zoom) and `>= 44px` tap targets; `<= 520px` keeps `.topbar-meta` (`#enrolled-count-pill`, `#logout-btn`) on a single horizontal row (`flex-wrap: nowrap`) without wrapping.
- **Standalone Policy Pages ([policy.css](static/policy.css)):** Styled with matching dark navy `#050b18` reader typography for [terms.html](static/terms.html), [schedule-policy.html](static/schedule-policy.html), and [security.html](static/security.html).
