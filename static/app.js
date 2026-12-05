const $ = (id) => document.getElementById(id);

let currentStudent = null;
let pollTimer = null;
let pollDeadlineTimer = null;
let manualRunPending = false;
let latestRunId = 0;
let manualRunStartId = 0;
let selectedLoginMethod = "mobile_sms";
let selectedForgotMethod = "mobile_sms";
let currentRoute = "/";
let activeProfileTab = "details";
let initialStateLoaded = false;
let pendingOtpSessionId = null;
let forgotOtpSessionId = null;
let reconnectOtpSessionId = null;
let linkLoginOtpSessionId = null;
let residenceChangeOtpSessionId = null;
let otpTimerInterval = null;
let holidayControlStudentId = null;
let holidayControlDate = "";
const customSelectUpdaters = new Map();

function initCustomSelects() {
  document.querySelectorAll("select").forEach((select, index) => {
    if (select.dataset.customized) return;
    select.dataset.customized = "1";
    select.classList.add("native-select-hidden");
    select.setAttribute("aria-hidden", "true");
    select.tabIndex = -1;

    const wrapper = document.createElement("div");
    wrapper.className = "custom-select";

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "custom-select-trigger";
    trigger.setAttribute("role", "combobox");
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.setAttribute("aria-controls", `campus-select-menu-${select.id || index}`);
    const label = select.id
      ? document.querySelector(`label[for="${CSS.escape(select.id)}"]`)
      : null;
    if (select.getAttribute("aria-label") || label?.textContent) {
      trigger.setAttribute("aria-label", select.getAttribute("aria-label") || label.textContent.trim());
    }

    const labelSpan = document.createElement("span");
    labelSpan.className = "custom-select-label";

    const arrow = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    arrow.setAttribute("viewBox", "0 0 20 20");
    arrow.setAttribute("fill", "currentColor");
    arrow.setAttribute("class", "custom-select-arrow");
    arrow.innerHTML = '<path fill-rule="evenodd" d="M5.23 7.21a.75.75 0 011.06.02L10 11.168l3.71-3.938a.75.75 0 111.08 1.04l-4.25 4.5a.75.75 0 01-1.08 0l-4.25-4.5a.75.75 0 01.02-1.06z" clip-rule="evenodd" />';

    trigger.appendChild(labelSpan);
    trigger.appendChild(arrow);

    const menu = document.createElement("div");
    menu.className = "custom-select-menu";
    menu.setAttribute("role", "listbox");
    menu.id = `campus-select-menu-${select.id || index}`;

    const syncFromSelect = () => {
      const selectedOpt = select.options[select.selectedIndex] || select.options[0];
      labelSpan.textContent = selectedOpt ? selectedOpt.textContent : "";
      menu.querySelectorAll(".custom-select-option").forEach((optBtn) => {
        const isSelected = optBtn.dataset.value === select.value;
        optBtn.classList.toggle("selected", isSelected);
        optBtn.setAttribute("aria-selected", String(isSelected));
      });
    };

    const options = () => [...menu.querySelectorAll(".custom-select-option")];
    const focusOption = (targetIndex) => {
      const items = options();
      if (!items.length) return;
      const boundedIndex = (targetIndex + items.length) % items.length;
      items[boundedIndex].focus();
    };
    const setOpen = (open, returnFocus = false) => {
      wrapper.classList.toggle("open", open);
      wrapper.closest(".prefs-box")?.classList.toggle("has-open-select", open);
      trigger.setAttribute("aria-expanded", String(open));
      if (!open && returnFocus) trigger.focus();
    };

    [...select.options].forEach((opt) => {
      const optBtn = document.createElement("button");
      optBtn.type = "button";
      optBtn.className = "custom-select-option";
      optBtn.setAttribute("role", "option");
      optBtn.tabIndex = -1;
      optBtn.dataset.value = opt.value;
      optBtn.innerHTML = `<span>${escapeHtml(opt.textContent)}</span><span class="custom-select-check">✓</span>`;
      optBtn.addEventListener("click", () => {
        select.value = opt.value;
        select.dispatchEvent(new Event("change", { bubbles: true }));
        syncFromSelect();
        setOpen(false, true);
      });
      menu.appendChild(optBtn);
    });

    const closeAllSelects = () => {
      document.querySelectorAll(".custom-select.open").forEach((el) => {
        el.classList.remove("open");
        el.querySelector(".custom-select-trigger")?.setAttribute("aria-expanded", "false");
        el.closest(".prefs-box")?.classList.remove("has-open-select");
      });
    };

    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      const willOpen = !wrapper.classList.contains("open");
      closeAllSelects();
      setOpen(willOpen);
    });

    trigger.addEventListener("keydown", (event) => {
      if (!["ArrowDown", "ArrowUp", "Home", "End", "Enter", " "].includes(event.key)) return;
      event.preventDefault();
      if (!wrapper.classList.contains("open")) {
        closeAllSelects();
        setOpen(true);
        const selectedIndex = Math.max(0, select.selectedIndex);
        focusOption(event.key === "ArrowUp" || event.key === "End" ? options().length - 1 : selectedIndex);
        return;
      }
      if (event.key === "Home") focusOption(0);
      else if (event.key === "End") focusOption(options().length - 1);
      else focusOption(Math.max(0, select.selectedIndex + (event.key === "ArrowUp" ? -1 : 1)));
    });

    menu.addEventListener("keydown", (event) => {
      const items = options();
      const activeIndex = items.indexOf(document.activeElement);
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false, true);
      } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        focusOption(activeIndex + (event.key === "ArrowDown" ? 1 : -1));
      } else if (event.key === "Home" || event.key === "End") {
        event.preventDefault();
        focusOption(event.key === "Home" ? 0 : items.length - 1);
      } else if (event.key === "Tab") {
        setOpen(false);
      }
    });

    wrapper.addEventListener("focusout", (e) => {
      if (!wrapper.contains(e.relatedTarget)) {
        setOpen(false);
      }
    });

    select.addEventListener("change", syncFromSelect);
    syncFromSelect();
    if (select.id) customSelectUpdaters.set(select.id, syncFromSelect);

    wrapper.appendChild(trigger);
    wrapper.appendChild(menu);
    select.parentNode.insertBefore(wrapper, select.nextSibling);
  });

  document.addEventListener("click", () => {
    document.querySelectorAll(".custom-select.open").forEach((el) => {
      el.classList.remove("open");
      el.querySelector(".custom-select-trigger")?.setAttribute("aria-expanded", "false");
      el.closest(".prefs-box")?.classList.remove("has-open-select");
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".custom-select.open").forEach((el) => {
        el.classList.remove("open");
        el.querySelector(".custom-select-trigger")?.setAttribute("aria-expanded", "false");
        el.closest(".prefs-box")?.classList.remove("has-open-select");
      });
    }
  });
}

function initPasswordToggles() {
  document.querySelectorAll("input[type='password']").forEach((input) => {
    if (input.dataset.pwEnhanced) return;
    input.dataset.pwEnhanced = "1";
    const wrap = document.createElement("div");
    wrap.className = "input-wrap";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);

    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "pw-toggle";
    toggle.textContent = "Show";
    toggle.addEventListener("click", () => {
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      toggle.textContent = showing ? "Show" : "Hide";
    });
    wrap.appendChild(toggle);
  });
}

function startOtpCountdown(hintEl, seconds = 600) {
  if (otpTimerInterval) clearInterval(otpTimerInterval);
  let remaining = seconds;
  const tick = () => {
    const mins = String(Math.floor(remaining / 60)).padStart(2, "0");
    const secs = String(remaining % 60).padStart(2, "0");
    hintEl.textContent = `OTP session active — expires in ${mins}:${secs}`;
    if (remaining <= 0) {
      clearInterval(otpTimerInterval);
      otpTimerInterval = null;
      hintEl.textContent = "OTP session expired. Click Send OTP again.";
    }
    remaining -= 1;
  };
  tick();
  otpTimerInterval = setInterval(tick, 1000);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    credentials: "same-origin",
    cache: "no-store",
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    if (Array.isArray(data.detail)) {
      msg = data.detail.map((e) => (typeof e === "string" ? e : e?.msg || "")).filter(Boolean).join("; ") || msg;
    } else if (typeof data.detail === "string" && data.detail) {
      msg = data.detail;
    }
    throw new Error(msg);
  }
  return data;
}

function showAlert(elId, message, type = "error") {
  const el = $(elId);
  el.textContent = message;
  el.className = `alert ${type === "success" ? "alert-success" : "alert-error"}`;
  el.scrollIntoView({ behavior: "smooth", block: "center" });
}

function hideAlert(elId) {
  $(elId).className = "alert hidden";
}

function formatIST(isoStr) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return isoStr;
  return (
    d.toLocaleString("en-IN", {
      timeZone: "Asia/Kolkata",
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    }) + " IST"
  );
}

function statusPillClass(status) {
  if (status === "success") return "pill-success";
  if (status === "running") return "pill-info";
  if (status === "partial") return "pill-warning";
  return "pill-danger";
}

function triggerLabel(trigger) {
  if (trigger === "scheduled_book") return "Scheduled Meal Booking";
  if (trigger === "scheduled_verify") return "8:00 PM Verification Pass";
  if (trigger === "scheduled_catchup") return "New Enrollment Booking";
  return "Manual Booking";
}

function profileTabFromPath(pathname) {
  if (pathname === "/profile/link") return "link";
  if (pathname === "/profile/settings") return "settings";
  if (pathname === "/profile/security") return "security";
  return "details";
}

function profilePathForTab(tab) {
  if (tab === "link") return "/profile/link";
  if (tab === "settings") return "/profile/settings";
  if (tab === "security") return "/profile/security";
  return "/profile/details";
}

function routeFromPath(pathname) {
  if (pathname === "/connect") return "/connect";
  if (pathname === "/signin") return "/signin";
  if (pathname === "/forgot") return "/forgot";
  if (pathname === "/dashboard") return "/dashboard";
  if (pathname === "/profile" || pathname.startsWith("/profile/")) return "/profile";
  return "/";
}

function setProfileTab(tab, { push = true, replace = false, animate = true, keepAlert = false } = {}) {
  const valid = ["details", "link", "settings", "security"].includes(tab) ? tab : "details";
  const tabChanged = activeProfileTab !== valid;
  activeProfileTab = valid;
  if (!keepAlert && tabChanged) hideAlert("profile-alert");
  document.querySelectorAll(".profile-tab-btn").forEach((btn) => {
    const active = btn.dataset.profileTab === valid;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll("[data-profile-panel]").forEach((panel) => {
    const active = panel.dataset.profilePanel === valid;
    panel.classList.toggle("hidden", !active);
    panel.classList.remove("page-enter");
    if (active && animate) {
      void panel.offsetWidth;
      panel.classList.add("page-enter");
    }
  });
  if (push && currentRoute === "/profile") {
    const nextUrl = profilePathForTab(valid);
    if (window.location.pathname !== nextUrl) {
      const fn = replace ? "replaceState" : "pushState";
      window.history[fn]({ route: "/profile", profileTab: valid }, "", nextUrl);
    }
  }
  if (initialStateLoaded) refreshHealth();
}

let mealStageTimer = null;
let mealSwapTimer = null;

function playMealLoadingAnimation(durationMs = 1150) {
  if (window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches) return;
  const stage = $("meal-stage");
  if (!stage) return;
  if (mealStageTimer) {
    clearTimeout(mealStageTimer);
    mealStageTimer = null;
  }
  stage.classList.remove("active");
  void stage.offsetWidth;
  stage.classList.add("active");
  if (durationMs > 0) {
    mealStageTimer = setTimeout(() => {
      stage.classList.remove("active");
      mealStageTimer = null;
    }, durationMs);
  }
}

function stopMealLoadingAnimation() {
  if (mealStageTimer) {
    clearTimeout(mealStageTimer);
    mealStageTimer = null;
  }
  $("meal-stage")?.classList.remove("active");
}

function clearDashboardDomVisuals() {
  ["dash-name", "dash-residence-type", "dash-meta", "dash-login-identifiers", "dash-schedule", "profile-primary-ident"].forEach((id) => {
    const el = $(id);
    if (el) el.textContent = "";
  });
  if ($("profile-linked-list")) {
    $("profile-linked-list").textContent = "";
  }
  if ($("runs-container")) {
    $("runs-container").textContent = "";
  }
  $("reconnect-card")?.classList.add("hidden");
  $("policy-grandfathered-notice")?.classList.add("hidden");
  $("policy-consent-card")?.classList.add("hidden");
  $("reconn-verify-row")?.classList.add("hidden");
  $("link-login-verify-row")?.classList.add("hidden");
  $("residence-change-otp")?.classList.add("hidden");
  $("residence-change-verify-row")?.classList.add("hidden");
  ["prefs-form", "profile-details-form", "profile-settings-form", "profile-passphrase-form", "policy-consent-form"].forEach((id) => {
    $(id)?.reset();
  });
  customSelectUpdaters.forEach((fn) => fn());
  hideAlert("dash-alert");
  hideAlert("profile-alert");
}

function clearAllSensitiveUiState({ deferDashboardVisuals = false } = {}) {
  if (otpTimerInterval) {
    clearInterval(otpTimerInterval);
    otpTimerInterval = null;
  }
  pendingOtpSessionId = null;
  forgotOtpSessionId = null;
  reconnectOtpSessionId = null;
  linkLoginOtpSessionId = null;
  residenceChangeOtpSessionId = null;
  latestRunId = 0;
  manualRunStartId = 0;

  ["login-form", "enroll-form", "forgot-form", "profile-passphrase-form"].forEach((id) => {
    $(id)?.reset();
  });

  document
    .querySelectorAll('input[type="text"], input[type="email"], input[type="password"], input[type="tel"], input[type="number"]')
    .forEach((inp) => {
      inp.value = "";
      if (inp.dataset.pwEnhanced) {
        inp.type = "password";
      }
    });
  document.querySelectorAll(".pw-toggle").forEach((btn) => {
    btn.textContent = "Show";
  });

  ["otp-code-row", "forgot-verify-row"].forEach((id) => {
    $(id)?.classList.add("hidden");
  });
  ["enroll-terms-box", "enroll-schedule-box"].forEach((id) => {
    $(id)?.classList.remove("consent-missing");
  });
  if (!deferDashboardVisuals) {
    clearDashboardDomVisuals();
  }
  if ($("otp-sent-hint")) {
    $("otp-sent-hint").textContent = "We only save your SpaceBasic OTP session token, never a password.";
  }
  if ($("forgot-otp-hint")) {
    $("forgot-otp-hint").textContent = "Use the mobile number or email registered on your SpaceBasic account.";
  }
  hideAlert("auth-alert");
}

function showView(route, { push = true, replace = false, animate = true } = {}) {
  const normalized = routeFromPath(route);
  if ((normalized === "/dashboard" || normalized === "/profile") && !currentStudent) {
    return showView("/signin", { push: false, replace: true, animate: false });
  }
  if (normalized === "/profile" && route.startsWith("/profile/")) {
    activeProfileTab = profileTabFromPath(route);
  }
  const changed = currentRoute !== normalized;
  currentRoute = normalized;
  const targetUrl = normalized === "/profile" ? profilePathForTab(activeProfileTab) : normalized;
  if (push && window.location.pathname !== targetUrl) {
    const fn = replace ? "replaceState" : "pushState";
    window.history[fn]({ route: normalized, profileTab: activeProfileTab }, "", targetUrl);
  }
  if (mealSwapTimer) {
    clearTimeout(mealSwapTimer);
    mealSwapTimer = null;
  }

  const applySectionVisibility = (enterAnim) => {
    const sections = {
      "/": $("landing-view"),
      "/connect": $("connect-view"),
      "/signin": $("signin-view"),
      "/forgot": $("forgot-view"),
      "/dashboard": $("dashboard-section"),
      "/profile": $("profile-section"),
    };
    Object.entries(sections).forEach(([key, el]) => {
      if (!el) return;
      const active = key === normalized;
      el.classList.toggle("hidden", !active);
      el.classList.remove("page-enter");
      if (active && enterAnim) {
        void el.offsetWidth;
        el.classList.add("page-enter");
      }
    });
    $("logout-btn")?.classList.toggle("hidden", !currentStudent);
    $("profile-nav-btn")?.classList.toggle("hidden", !currentStudent);
    $("profile-nav-btn")?.classList.toggle("active", normalized === "/profile");
    if (normalized === "/profile") {
      setProfileTab(activeProfileTab, { push: false, animate: false, keepAlert: true });
    }
    if (!currentStudent) {
      clearDashboardDomVisuals();
    }
  };

  hideAlert("auth-alert");
  if (changed && initialStateLoaded) {
    refreshHealth();
  }
  const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;
  if (animate && changed && !reduceMotion) {
    playMealLoadingAnimation(1150);
    // Swap the page strictly behind the separate blurred backdrop so content never merges.
    mealSwapTimer = setTimeout(() => {
      applySectionVisibility(true);
      mealSwapTimer = null;
    }, 260);
    return;
  }
  applySectionVisibility(false);
}

function loginMethodLabel(method) {
  if (method === "mobile_sms") return "Mobile No (SMS OTP)";
  if (method === "mobile_whatsapp") return "Mobile No (WhatsApp OTP)";
  if (method === "email_otp") return "Email OTP";
  return "SpaceBasic Session (OTP)";
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderRuns(runs) {
  const container = $("runs-container");
  latestRunId = Math.max(latestRunId, Number(runs?.[0]?.id || 0));
  const hasRunning = Boolean(runs && runs.some((r) => r.status === "running"));
  const bookedRuns = (runs || []).filter((run) => {
    if (run.status !== "success") return false;
    if (Array.isArray(run.details?.booked)) {
      return run.details.booked.length > 0;
    }
    return !String(run.message || "").includes("already confirmed");
  });

  container.textContent = "";
  if (bookedRuns.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent =
      'No successful meal bookings recorded yet. Click "Run Booking Now" or wait for the next scheduled booking run.';
    container.appendChild(empty);
  } else {
    const frag = document.createDocumentFragment();
    bookedRuns.forEach((run) => {
      const item = document.createElement("div");
      item.className = "run-item";

      const top = document.createElement("div");
      top.className = "run-top";
      const title = document.createElement("strong");
      title.textContent = triggerLabel(run.trigger_type);
      const pill = document.createElement("span");
      pill.className = "pill pill-success";
      pill.textContent = "Booked";
      top.appendChild(title);
      top.appendChild(pill);

      const meta = document.createElement("div");
      meta.className = "run-meta";
      meta.textContent = `Booked at: ${formatIST(run.finished_at || run.started_at)}`;

      const msg = document.createElement("p");
      msg.className = "run-msg";
      msg.textContent = String(run.message || "");

      item.appendChild(top);
      item.appendChild(meta);
      item.appendChild(msg);

      frag.appendChild(item);
    });
    container.appendChild(frag);
  }

  if (hasRunning && !pollTimer) {
    pollTimer = setInterval(refreshMe, 4000);
  }
  if (hasRunning) {
    manualRunPending = false;
    if (pollDeadlineTimer) {
      clearTimeout(pollDeadlineTimer);
      pollDeadlineTimer = null;
    }
  } else if (manualRunPending && latestRunId > manualRunStartId) {
    manualRunPending = false;
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    if (pollDeadlineTimer) {
      clearTimeout(pollDeadlineTimer);
      pollDeadlineTimer = null;
    }
  } else if (!hasRunning && pollTimer && !manualRunPending) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function renderMealSelection(prefix, student) {
  const lunchOnly = ["day_scholar", "outside_hostel_pg"].includes(student?.residence_type);
  for (const meal of ["breakfast", "lunch", "dinner"]) {
    const input = $(`${prefix}-${meal}`);
    if (!input) continue;
    input.checked = lunchOnly ? meal === "lunch" : Boolean(student?.[`book_${meal}`]);
    input.disabled = lunchOnly;
  }
  const note = $(`${prefix}-meal-policy-note`);
  if (note) {
    note.classList.toggle("hidden", !lunchOnly);
    note.textContent = student?.residence_type === "outside_hostel_pg"
      ? "Lunch only. Outside Hostel / PG meals are booked Monday–Friday; runs that target Saturday or Sunday are skipped."
      : "Lunch only. Day Scholar meals are booked Monday–Saturday; runs that target Sunday are skipped. Sunday runs can book Monday lunch.";
  }
}

let enrollmentLunchOnlyActive = false;
function syncEnrollmentMealSelection() {
  const residenceType = $("enroll-residence-type")?.value || "";
  const lunchOnly = ["day_scholar", "outside_hostel_pg"].includes(residenceType);
  if (lunchOnly) {
    renderMealSelection("enroll", { residence_type: residenceType });
  } else {
    if (enrollmentLunchOnlyActive) {
      for (const meal of ["breakfast", "lunch", "dinner"]) {
        const input = $(`enroll-${meal}`);
        if (input) input.checked = true;
      }
    }
    for (const meal of ["breakfast", "lunch", "dinner"]) {
      const input = $(`enroll-${meal}`);
      if (input) input.disabled = false;
    }
    $("enroll-meal-policy-note")?.classList.add("hidden");
  }
  enrollmentLunchOnlyActive = lunchOnly;
}

function renderProfileSection(data) {
  if (!currentStudent) return;
  const ident = currentStudent.login_identifier || currentStudent.spacebasic_email || "";
  const loginIdentifiers = data.login_identifiers || (ident ? [ident] : []);
  if ($("profile-name")) $("profile-name").value = currentStudent.full_name || "";
  if ($("profile-primary-ident")) {
    $("profile-primary-ident").textContent = `${ident} • ${loginMethodLabel(currentStudent.login_method)}`;
  }
  const linkedList = $("profile-linked-list");
  if (linkedList) {
    linkedList.textContent = "";
    loginIdentifiers.forEach((item) => {
      const chip = document.createElement("span");
      chip.className = "pill pill-enrolled";
      chip.textContent = item;
      linkedList.appendChild(chip);
    });
  }
  if ($("profile-status-pill")) {
    const isConnected = currentStudent.connection_status !== "reauth_required";
    $("profile-status-pill").textContent = isConnected ? "Connected" : "Reconnect Needed";
    $("profile-status-pill").className = `pill ${isConnected ? "pill-info" : "pill-danger"}`;
  }
  renderMealSelection("profile", currentStudent);
  if ($("profile-residence-type")) {
    $("profile-residence-type").value = currentStudent.residence_type || "";
    customSelectUpdaters.get("profile-residence-type")?.();
  }
  residenceChangeOtpSessionId = null;
  $("residence-change-otp")?.classList.add("hidden");
  $("residence-change-verify-row")?.classList.add("hidden");
  if ($("residence-change-otp-code")) $("residence-change-otp-code").value = "";
  const methodHint = $("residence-change-method-hint");
  if (methodHint) {
    methodHint.textContent = `We’ll send an OTP using your enrolled ${loginMethodLabel(currentStudent.login_method)} sign-in.`;
  }
  if ($("profile-priority")) {
    $("profile-priority").value = (currentStudent.diet_priority || ["non_veg", "eggetarian", "veg"]).join(",");
    customSelectUpdaters.get("profile-priority")?.();
  }
  if ($("profile-verify-pass")) $("profile-verify-pass").checked = Boolean(currentStudent.verify_enabled);
}

function renderDashboard(data, { animate = true, preserveRoute = false, routeOverride = null } = {}) {
  currentStudent = data.student;
  if (data.stats) {
    applyHealthMeta(data);
  }
  const targetRoute =
    routeOverride || (preserveRoute && currentRoute === "/profile" ? "/profile" : "/dashboard");
  showView(targetRoute, { push: true, animate });
  const policyConsentRequired = Boolean(currentStudent.policy_acceptance_required);
  const grandfathered = currentStudent.policy_consent_status === "grandfathered";
  $("policy-consent-card")?.classList.toggle("hidden", !policyConsentRequired);
  $("policy-grandfathered-notice")?.classList.toggle("hidden", !grandfathered);
  $("run-now-btn").disabled = policyConsentRequired;

  $("dash-name").textContent = currentStudent.full_name;
  const ident = currentStudent.login_identifier || currentStudent.spacebasic_email;
  $("dash-meta").textContent = `${ident} • ${loginMethodLabel(currentStudent.login_method)}`;
  const loginIdentifiers = data.login_identifiers || [ident];
  $("dash-login-identifiers").textContent = `Sign in with: ${loginIdentifiers.join(" • ")}`;

  const badge = $("dash-active-badge");
  badge.textContent = currentStudent.is_active ? "Active" : "Paused";
  badge.className = `pill ${currentStudent.is_active ? "pill-success" : "pill-warning"}`;

  const connBadge = $("dash-conn-badge");
  const isConnected = currentStudent.connection_status !== "reauth_required";
  connBadge.textContent = isConnected
    ? currentStudent.has_saved_session
      ? "Session Saved"
      : "Connected"
    : "Reconnect Required";
  connBadge.className = `pill ${isConnected ? "pill-info" : "pill-danger"}`;
  $("reconnect-card").classList.toggle("hidden", isConnected);
  const reconnMethod = ["mobile_sms", "mobile_whatsapp", "email_otp"].includes(currentStudent.login_method)
    ? currentStudent.login_method
    : "mobile_sms";
  $("reconn-method").value = reconnMethod;
  customSelectUpdaters.get("reconn-method")?.();
  $("reconn-identifier").value = ident || "";

  $("toggle-active-btn").textContent = currentStudent.is_active
    ? "Pause Auto-Booking"
    : "Resume Auto-Booking";

  const sched = data.schedule || {};
  $("dash-schedule").textContent = `Next Booking: ${formatIST(sched.next_booking_ist)} • Next Verification: ${formatIST(sched.next_verify_ist)}`;

  renderMealSelection("pref", currentStudent);
  const residenceLabels = {
    v_hostel: "V Hostel",
    day_scholar: "Day Scholar",
    outside_hostel_pg: "Outside Hostel / PG",
  };
  const residenceLabel = residenceLabels[currentStudent.residence_type] || "Not set";
  $("dash-residence-type").textContent = `Residence: ${residenceLabel}`;
  $("pref-priority").value = (currentStudent.diet_priority || ["non_veg", "eggetarian", "veg"]).join(",");
  customSelectUpdaters.get("pref-priority")?.();
  $("pref-verify-pass").checked = currentStudent.verify_enabled;

  renderProfileSection(data);
  renderRuns(data.runs || []);
  void refreshHolidayBookingControl();
}

function nextISTDate() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  const today = new Date(Date.UTC(Number(values.year), Number(values.month) - 1, Number(values.day)));
  today.setUTCDate(today.getUTCDate() + 1);
  return today.toISOString().slice(0, 10);
}

function holidayDateLabel(isoDate) {
  const date = new Date(`${isoDate}T12:00:00+05:30`);
  return Number.isNaN(date.getTime())
    ? isoDate
    : date.toLocaleDateString("en-IN", {
        timeZone: "Asia/Kolkata",
        weekday: "long",
        day: "numeric",
        month: "long",
      });
}

function renderHolidayBookingControl(state) {
  const card = $("holiday-stop-card");
  const button = $("holiday-stop-btn");
  const dateLabel = holidayDateLabel(state.booking_date);
  card.classList.remove("hidden");
  button.dataset.paused = String(Boolean(state.paused));
  button.textContent = state.paused ? "Resume Tomorrow's Bookings" : "Stop Tomorrow's Bookings";
  button.className = `btn ${state.paused ? "btn-secondary" : "btn-danger"}`;
  button.disabled = false;
  $("holiday-stop-status").textContent = state.paused
    ? `Day Scholar and Outside Hostel / PG booking is stopped for ${dateLabel}.`
    : `Next-day booking is scheduled for ${dateLabel}.`;
}

async function refreshHolidayBookingControl(force = false) {
  const card = $("holiday-stop-card");
  if (!currentStudent) {
    card.classList.add("hidden");
    holidayControlStudentId = null;
    holidayControlDate = "";
    return;
  }
  const studentId = currentStudent.id;
  const expectedDate = nextISTDate();
  if (!force && holidayControlStudentId === studentId && holidayControlDate === expectedDate) return;
  holidayControlStudentId = studentId;
  holidayControlDate = expectedDate;
  card.classList.add("hidden");
  try {
    const state = await api("/api/admin/holiday-booking");
    if (currentStudent?.id !== studentId || !state.available) return;
    holidayControlDate = state.booking_date;
    renderHolidayBookingControl(state);
  } catch {
    if (currentStudent?.id === studentId) card.classList.add("hidden");
  }
}

$("holiday-stop-btn")?.addEventListener("click", async () => {
  const button = $("holiday-stop-btn");
  button.disabled = true;
  $("holiday-stop-alert").className = "alert hidden mt-12";
  try {
    const state = await api("/api/admin/holiday-booking", {
      method: "PUT",
      body: JSON.stringify({ paused: button.dataset.paused !== "true" }),
    });
    renderHolidayBookingControl(state);
    const alert = $("holiday-stop-alert");
    alert.textContent = state.message;
    alert.className = "alert alert-success mt-12";
  } catch (err) {
    button.disabled = false;
    const alert = $("holiday-stop-alert");
    alert.textContent = err.message;
    alert.className = "alert alert-error mt-12";
  }
});

function renderLoggedOut(targetRoute, { animate = true } = {}) {
  currentStudent = null;
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (pollDeadlineTimer) {
    clearTimeout(pollDeadlineTimer);
    pollDeadlineTimer = null;
  }
  manualRunPending = false;
  holidayControlStudentId = null;
  holidayControlDate = "";
  $("holiday-stop-card")?.classList.add("hidden");
  clearAllSensitiveUiState({ deferDashboardVisuals: animate });
  const fallback = routeFromPath(window.location.pathname);
  const protectedRoute = fallback === "/dashboard" || fallback === "/profile";
  const dest = targetRoute || (protectedRoute ? "/" : fallback);
  showView(dest, { push: true, replace: protectedRoute, animate });
}

function setLoginMethod(method) {
  const prevWasEmail = selectedLoginMethod === "email_otp";
  selectedLoginMethod = method === "email_password" ? "mobile_sms" : method;
  const isEmailOtp = selectedLoginMethod === "email_otp";
  pendingOtpSessionId = null;
  if (otpTimerInterval) {
    clearInterval(otpTimerInterval);
    otpTimerInterval = null;
  }
  hideAlert("auth-alert");
  document.querySelectorAll(".method-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.method === selectedLoginMethod);
  });

  $("otp-code-row").classList.add("hidden");
  $("enroll-otp-code").value = "";
  if (prevWasEmail !== isEmailOtp && $("enroll-otp-identifier")) {
    $("enroll-otp-identifier").value = "";
  }
  if ($("otp-sent-hint")) {
    $("otp-sent-hint").textContent = "We only save your SpaceBasic OTP session token, never a password.";
  }

  $("otp-identifier-label").textContent = isEmailOtp
    ? "SpaceBasic Email ID"
    : "SpaceBasic Mobile Number";
  $("enroll-otp-identifier").placeholder = isEmailOtp
    ? "student@university.edu"
    : "e.g., 9876543210";
  $("send-otp-btn").textContent =
    selectedLoginMethod === "mobile_whatsapp"
      ? "Send WhatsApp OTP"
      : selectedLoginMethod === "mobile_sms"
      ? "Send SMS OTP"
      : "Send Email OTP";
}

function setForgotMethod(method) {
  const prevWasEmail = selectedForgotMethod === "email_otp";
  selectedForgotMethod = method;
  const isEmailOtp = selectedForgotMethod === "email_otp";
  forgotOtpSessionId = null;
  if (otpTimerInterval) {
    clearInterval(otpTimerInterval);
    otpTimerInterval = null;
  }
  hideAlert("auth-alert");
  document.querySelectorAll(".forgot-method-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.method === selectedForgotMethod);
  });
  $("forgot-verify-row")?.classList.add("hidden");
  if ($("forgot-otp-code")) $("forgot-otp-code").value = "";
  if (prevWasEmail !== isEmailOtp && $("forgot-identifier")) {
    $("forgot-identifier").value = "";
  }
  if ($("forgot-otp-hint")) {
    $("forgot-otp-hint").textContent = "Use the mobile number or email registered on your SpaceBasic account.";
  }
  if ($("forgot-ident-label")) {
    $("forgot-ident-label").textContent = isEmailOtp
      ? "SpaceBasic Email ID"
      : "SpaceBasic Mobile Number";
  }
  if ($("forgot-identifier")) {
    $("forgot-identifier").placeholder = isEmailOtp
      ? "student@university.edu"
      : "e.g., 9876543210";
  }
  if ($("forgot-send-btn")) {
    $("forgot-send-btn").textContent =
      selectedForgotMethod === "mobile_whatsapp"
        ? "Send WhatsApp OTP"
        : selectedForgotMethod === "mobile_sms"
        ? "Send SMS OTP"
        : "Send Email OTP";
  }
}

document.querySelectorAll(".method-btn").forEach((btn) => {
  btn.addEventListener("click", () => setLoginMethod(btn.dataset.method));
});
document.querySelectorAll(".forgot-method-btn").forEach((btn) => {
  btn.addEventListener("click", () => setForgotMethod(btn.dataset.method));
});

// Page Navigation Buttons
$("brand-home-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  showView(currentStudent ? "/dashboard" : "/");
});
$("profile-nav-btn")?.addEventListener("click", () => {
  if (!currentStudent) return showView("/signin");
  showView(currentRoute === "/profile" ? "/dashboard" : profilePathForTab(activeProfileTab));
});
$("profile-back-btn")?.addEventListener("click", () => showView("/dashboard"));
document.querySelectorAll(".profile-tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => setProfileTab(btn.dataset.profileTab, { push: true, animate: true }));
});
$("go-connect-btn")?.addEventListener("click", () => showView("/connect"));
$("go-signin-btn")?.addEventListener("click", () => showView("/signin"));
$("connect-back-btn")?.addEventListener("click", () => showView("/"));
$("connect-to-signin-btn")?.addEventListener("click", () => showView("/signin"));
$("signin-back-btn")?.addEventListener("click", () => showView("/"));
$("signin-to-connect-btn")?.addEventListener("click", () => showView("/connect"));
$("go-forgot-btn")?.addEventListener("click", () => {
  setForgotMethod(selectedForgotMethod);
  if ($("login-identifier")?.value.trim() && $("forgot-identifier")) {
    $("forgot-identifier").value = $("login-identifier").value.trim();
  }
  showView("/forgot");
});
$("forgot-back-btn")?.addEventListener("click", () => showView("/signin"));
$("forgot-to-connect-btn")?.addEventListener("click", () => showView("/connect"));

window.addEventListener("popstate", () => {
  const path = window.location.pathname;
  const nextRoute = routeFromPath(path);
  if (!currentStudent) {
    showView(nextRoute, { push: false });
    return;
  }
  if (nextRoute === "/profile") {
    activeProfileTab = profileTabFromPath(path);
    if (currentRoute === "/profile") {
      setProfileTab(activeProfileTab, { push: false, animate: true });
    } else {
      showView(path, { push: false });
    }
    return;
  }
  showView("/dashboard", { push: false });
});

// Send OTP (Enroll)
$("send-otp-btn").addEventListener("click", async () => {
  hideAlert("auth-alert");
  const identifier = $("enroll-otp-identifier").value.trim();
  if (!identifier) {
    showAlert("auth-alert", "Please enter your SpaceBasic Email or Mobile Number first.");
    return;
  }
  const btn = $("send-otp-btn");
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = "Contacting SpaceBasic...";

  try {
    const res = await api("/api/spacebasic/otp/start", {
      method: "POST",
      body: JSON.stringify({
        login_method: selectedLoginMethod,
        identifier,
        purpose: "enroll",
      }),
    });
    pendingOtpSessionId = res.otp_session_id;
    $("otp-code-row").classList.remove("hidden");
    startOtpCountdown($("otp-sent-hint"), 600);
    showAlert("auth-alert", res.message, "success");
    $("enroll-otp-code")?.focus();
  } catch (err) {
    showAlert("auth-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

// Forgot Passphrase: Send OTP & Reset
$("forgot-send-btn")?.addEventListener("click", async () => {
  hideAlert("auth-alert");
  const identifier = $("forgot-identifier")?.value.trim() || "";
  if (!identifier) {
    showAlert("auth-alert", "Please enter your SpaceBasic Email or Mobile Number first.");
    $("forgot-identifier")?.focus();
    return;
  }
  const btn = $("forgot-send-btn");
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = "Sending OTP...";
  try {
    const res = await api("/api/spacebasic/otp/start", {
      method: "POST",
      body: JSON.stringify({
        login_method: selectedForgotMethod,
        identifier,
        purpose: "forgot_passphrase",
      }),
    });
    forgotOtpSessionId = res.otp_session_id;
    $("forgot-verify-row")?.classList.remove("hidden");
    startOtpCountdown($("forgot-otp-hint"), 600);
    showAlert("auth-alert", res.message, "success");
    $("forgot-otp-code")?.focus();
  } catch (err) {
    showAlert("auth-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$("forgot-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("auth-alert");
  if (!forgotOtpSessionId) {
    showAlert("auth-alert", "Please click Send OTP first to verify your SpaceBasic account.");
    return;
  }
  const otpCode = $("forgot-otp-code")?.value.trim() || "";
  const newPass = $("forgot-new-passphrase")?.value || "";
  if (!otpCode) {
    showAlert("auth-alert", "Please enter the SpaceBasic OTP code.");
    $("forgot-otp-code")?.focus();
    return;
  }
  const btn = $("forgot-submit-btn");
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = "Verifying & Updating...";
  try {
    const data = await api("/api/auth/reset-passphrase-otp", {
      method: "POST",
      body: JSON.stringify({
        otp_session_id: forgotOtpSessionId,
        otp_code: otpCode,
        login_method: selectedForgotMethod,
        identifier: $("forgot-identifier")?.value.trim() || "",
        new_dashboard_passphrase: newPass,
      }),
    });
    forgotOtpSessionId = null;
    clearAllSensitiveUiState();
    renderDashboard(data);
    await refreshHealth();
    showAlert("dash-alert", data.message || "New passphrase saved!", "success");
  } catch (err) {
    showAlert("auth-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

// Enrollment requires separate policy acceptance and a matching typed signature.
$("enroll-terms")?.addEventListener("change", () => {
  if ($("enroll-terms")?.checked) $("enroll-terms-box")?.classList.remove("consent-missing");
});
$("enroll-schedule-policy")?.addEventListener("change", () => {
  if ($("enroll-schedule-policy")?.checked) $("enroll-schedule-box")?.classList.remove("consent-missing");
});

$("enroll-residence-type").addEventListener("change", syncEnrollmentMealSelection);
syncEnrollmentMealSelection();

$("enroll-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("auth-alert");
  ["enroll-terms-box", "enroll-schedule-box"].forEach((id) => {
    $(id)?.classList.remove("consent-missing");
  });
  const btn = $("enroll-submit");
  btn.disabled = true;
  const orig = btn.textContent;

  try {
    const ident = $("enroll-otp-identifier").value.trim();
    const otp = $("enroll-otp-code").value.trim();
    if (!$("enroll-terms")?.checked || !$("enroll-schedule-policy")?.checked) {
      if (!$("enroll-terms")?.checked) {
        $("enroll-terms-box")?.classList.add("consent-missing");
        $("enroll-terms")?.focus();
      }
      if (!$("enroll-schedule-policy")?.checked) $("enroll-schedule-box")?.classList.add("consent-missing");
      throw new Error("Please accept both the Terms & Privacy and the Schedule Policy.");
    }
    const fullName = $("enroll-name").value.trim();
    const signatureName = $("enroll-signature-name").value.trim();
    const normalizeName = (value) => value.split(/\s+/).filter(Boolean).join(" ").toLocaleLowerCase();
    if (normalizeName(signatureName) !== normalizeName(fullName)) {
      $("enroll-signature-name").focus();
      throw new Error("Your electronic signature must match your enrolled full name.");
    }
    if (!pendingOtpSessionId) {
      throw new Error("Please click Send OTP first to request your SpaceBasic OTP.");
    }
    if (!otp) {
      throw new Error("Please enter the OTP you received from SpaceBasic.");
    }
    btn.textContent = "Verifying OTP & Saving Session...";
    await api("/api/students/enroll-otp", {
      method: "POST",
      body: JSON.stringify({
        full_name: fullName,
        residence_type: $("enroll-residence-type").value,
        dashboard_passphrase: $("enroll-passphrase").value,
        book_breakfast: $("enroll-breakfast").checked,
        book_lunch: $("enroll-lunch").checked,
        book_dinner: $("enroll-dinner").checked,
        diet_priority: $("enroll-priority").value.split(","),
        only_if_non_veg_or_egg: false,
        verify_enabled: $("enroll-verify-pass").checked,
        terms_accepted: $("enroll-terms").checked,
        schedule_policy_accepted: $("enroll-schedule-policy").checked,
        electronic_signature_name: signatureName,
        otp_session_id: pendingOtpSessionId,
        otp_code: otp,
        login_method: selectedLoginMethod,
        identifier: ident,
      }),
    });

    btn.textContent = "Running initial meal booking...";
    let firstRunMsg = "Connected! Your SpaceBasic OTP session is saved and daily auto-booking is active.";
    try {
      const firstRun = await api("/api/me/run-now", { method: "POST" });
      if (firstRun?.message) {
        firstRunMsg = `Connected! ${firstRun.message}`;
      }
    } catch {
      // Initial booking run can still be retried manually or by the scheduled job.
    }

    clearAllSensitiveUiState();
    await refreshMe();
    await refreshHealth();
    showAlert("dash-alert", firstRunMsg, "success");
  } catch (err) {
    showAlert("auth-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

// Existing accounts re-confirm the two current documents without signing again.
$("policy-consent-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("policy-consent-submit");
  btn.disabled = true;
  try {
    if (!$("existing-terms")?.checked || !$("existing-schedule-policy")?.checked) {
      throw new Error("Please accept both the Terms & Privacy and the Schedule Policy.");
    }
    const data = await api("/api/me/policies/accept", {
      method: "POST",
      body: JSON.stringify({
        terms_accepted: $("existing-terms").checked,
        schedule_policy_accepted: $("existing-schedule-policy").checked,
      }),
    });
    $("policy-consent-form").reset();
    await refreshMe();
    showAlert("dash-alert", data.message || "Policy acceptance recorded.", "success");
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

// Login
$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("auth-alert");
  const btn = $("login-submit");
  const orig = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Signing in...";
  try {
    const data = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        identifier: $("login-identifier").value.trim(),
        dashboard_passphrase: $("login-passphrase").value,
      }),
    });
    clearAllSensitiveUiState();
    renderDashboard(data);
  } catch (err) {
    showAlert("auth-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

// Logout
$("logout-btn").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } finally {
    renderLoggedOut("/");
  }
});

// Reconnect OTP inside Dashboard
$("open-reconnect-btn").addEventListener("click", () => {
  $("reconnect-card").classList.remove("hidden");
  $("reconn-identifier").value =
    currentStudent?.login_identifier || currentStudent?.spacebasic_email || "";
});

$("reconn-send-btn").addEventListener("click", async () => {
  hideAlert("dash-alert");
  const method = $("reconn-method").value;
  const identifier = $("reconn-identifier").value.trim();
  const btn = $("reconn-send-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/spacebasic/otp/start", {
      method: "POST",
      body: JSON.stringify({ login_method: method, identifier, purpose: "reconnect" }),
    });
    reconnectOtpSessionId = res.otp_session_id;
    $("reconn-verify-row").classList.remove("hidden");
    showAlert("dash-alert", res.message, "success");
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("reconn-verify-btn").addEventListener("click", async () => {
  hideAlert("dash-alert");
  if (!reconnectOtpSessionId) {
    showAlert("dash-alert", "Request a reconnect OTP first.");
    return;
  }
  const btn = $("reconn-verify-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/me/reconnect-otp", {
      method: "POST",
      body: JSON.stringify({
        otp_session_id: reconnectOtpSessionId,
        otp_code: $("reconn-otp-code").value.trim(),
        login_method: $("reconn-method").value,
        identifier: $("reconn-identifier").value.trim(),
      }),
    });
    reconnectOtpSessionId = null;
    $("reconn-otp-code").value = "";
    $("reconn-verify-row").classList.add("hidden");
    await refreshMe();
    showAlert("dash-alert", res.message, "success");
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("link-login-send-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  const identifier = $("link-login-identifier").value.trim();
  if (!identifier) {
    showAlert("profile-alert", "Enter the email address or mobile number you want to link.");
    return;
  }
  const btn = $("link-login-send-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/spacebasic/otp/start", {
      method: "POST",
      body: JSON.stringify({ login_method: $("link-login-method").value, identifier, purpose: "link" }),
    });
    linkLoginOtpSessionId = res.otp_session_id;
    $("link-login-verify-row").classList.remove("hidden");
    showAlert("profile-alert", res.message, "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("link-login-verify-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  if (!linkLoginOtpSessionId) {
    showAlert("profile-alert", "Request a verification OTP first.");
    return;
  }
  const btn = $("link-login-verify-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/me/link-login-identifier", {
      method: "POST",
      body: JSON.stringify({
        otp_session_id: linkLoginOtpSessionId,
        otp_code: $("link-login-otp").value.trim(),
        login_method: $("link-login-method").value,
        identifier: $("link-login-identifier").value.trim(),
        dashboard_passphrase: $("link-login-passphrase").value,
      }),
    });
    linkLoginOtpSessionId = null;
    $("link-login-otp").value = "";
    $("link-login-identifier").value = "";
    $("link-login-verify-row").classList.add("hidden");
    $("link-login-passphrase").value = "";
    await refreshMe(false, { preserveRoute: true });
    showAlert("profile-alert", res.message, "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

// Profile Details & Settings Forms
$("profile-residence-type")?.addEventListener("change", () => {
  const changed = $("profile-residence-type").value !== (currentStudent?.residence_type || "");
  residenceChangeOtpSessionId = null;
  $("residence-change-otp-code").value = "";
  $("residence-change-verify-row").classList.add("hidden");
  $("residence-change-otp").classList.toggle("hidden", !changed);
});

$("residence-change-send-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  const btn = $("residence-change-send-btn");
  if (!$("profile-residence-type").value || $("profile-residence-type").value === (currentStudent?.residence_type || "")) {
    showAlert("profile-alert", "Choose a different residence type before requesting verification.");
    return;
  }
  btn.disabled = true;
  try {
    const result = await api("/api/me/residence-type/otp/start", {
      method: "POST",
    });
    residenceChangeOtpSessionId = result.otp_session_id;
    $("residence-change-verify-row").classList.remove("hidden");
    showAlert("profile-alert", result.message || "SpaceBasic verification OTP sent.", "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("residence-change-verify-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  if (!residenceChangeOtpSessionId) {
    showAlert("profile-alert", "Send a new SpaceBasic OTP before verifying.");
    return;
  }
  const btn = $("residence-change-verify-btn");
  btn.disabled = true;
  try {
    const result = await api("/api/me/residence-type", {
      method: "POST",
      body: JSON.stringify({
        residence_type: $("profile-residence-type").value,
        otp_session_id: residenceChangeOtpSessionId,
        otp_code: $("residence-change-otp-code").value.trim(),
      }),
    });
    residenceChangeOtpSessionId = null;
    await refreshMe(false, { preserveRoute: true });
    showAlert("profile-alert", result.message || "Residence type updated after SpaceBasic OTP verification.", "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

$("profile-details-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("profile-alert");
  const fullName = $("profile-name")?.value.trim() || "";
  if (fullName.length < 2) {
    showAlert("profile-alert", "Full Name must be at least 2 characters.");
    return;
  }
  const btn = $("profile-save-details-btn");
  if (btn) btn.disabled = true;
  try {
    await api("/api/me/preferences", {
      method: "PATCH",
      body: JSON.stringify({ full_name: fullName }),
    });
    await refreshMe(false, { preserveRoute: true });
    showAlert("profile-alert", "Profile details saved.", "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    if (btn) btn.disabled = false;
  }
});

$("profile-settings-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("profile-alert");
  const btn = $("profile-save-settings-btn");
  if (btn) btn.disabled = true;
  try {
    if ($("profile-residence-type").value !== (currentStudent?.residence_type || "")) {
      throw new Error("Verify your linked SpaceBasic account with OTP to update the residence type.");
    }
    await api("/api/me/preferences", {
      method: "PATCH",
      body: JSON.stringify({
        book_breakfast: $("profile-breakfast").checked,
        book_lunch: $("profile-lunch").checked,
        book_dinner: $("profile-dinner").checked,
        diet_priority: $("profile-priority").value.split(","),
        verify_enabled: $("profile-verify-pass").checked,
        only_if_non_veg_or_egg: false,
      }),
    });
    await refreshMe(false, { preserveRoute: true });
    showAlert("profile-alert", "Booking settings saved.", "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    if (btn) btn.disabled = false;
  }
});

$("profile-passphrase-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("profile-alert");
  const currentPassphrase = $("profile-current-passphrase")?.value || "";
  const newPassphrase = $("profile-new-passphrase")?.value || "";
  const btn = $("profile-passphrase-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await api("/api/me/change-passphrase", {
      method: "POST",
      body: JSON.stringify({
        current_passphrase: currentPassphrase,
        new_passphrase: newPassphrase,
      }),
    });
    $("profile-passphrase-form")?.reset();
    document.querySelectorAll("#profile-passphrase-form input").forEach((inp) => {
      inp.value = "";
      if (inp.dataset.pwEnhanced) inp.type = "password";
    });
    showAlert("profile-alert", res.message || "Dashboard passphrase updated cleanly!", "success");
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    if (btn) btn.disabled = false;
  }
});

$("profile-reconnect-btn")?.addEventListener("click", () => {
  showView("/dashboard");
  setTimeout(() => {
    $("reconnect-card")?.classList.remove("hidden");
    $("reconn-identifier").value =
      currentStudent?.login_identifier || currentStudent?.spacebasic_email || "";
    $("reconnect-card")?.scrollIntoView({ behavior: "smooth", block: "center" });
  }, 290);
});

// Save preferences
$("prefs-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("dash-alert");
  try {
    const payload = {
      book_breakfast: $("pref-breakfast").checked,
      book_lunch: $("pref-lunch").checked,
      book_dinner: $("pref-dinner").checked,
      diet_priority: $("pref-priority").value.split(","),
      verify_enabled: $("pref-verify-pass").checked,
      only_if_non_veg_or_egg: false,
    };
    await api("/api/me/preferences", { method: "PATCH", body: JSON.stringify(payload) });
    await refreshMe();
    showAlert("dash-alert", "Settings saved.", "success");
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  }
});

// Pause / Resume
$("toggle-active-btn").addEventListener("click", async () => {
  if (!currentStudent) return;
  hideAlert("dash-alert");
  try {
    await api("/api/me/preferences", {
      method: "PATCH",
      body: JSON.stringify({ is_active: !currentStudent.is_active }),
    });
    await refreshMe();
    await refreshHealth();
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  }
});

// Run Now
$("run-now-btn").addEventListener("click", async () => {
  hideAlert("dash-alert");
  const btn = $("run-now-btn");
  const origText = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Checking & Booking...";
  try {
    const res = await api("/api/me/run-now", { method: "POST" });
    showAlert("dash-alert", res.message, "success");
    manualRunStartId = latestRunId;
    manualRunPending = Boolean(res.queued);
    if (res.queued) {
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = setInterval(refreshMe, 3000);
      await new Promise((resolve) => setTimeout(resolve, 500));
      await refreshMe();
      if (pollDeadlineTimer) clearTimeout(pollDeadlineTimer);
      pollDeadlineTimer = setTimeout(() => {
        manualRunPending = false;
        if (pollTimer) clearInterval(pollTimer);
        pollTimer = null;
        pollDeadlineTimer = null;
      }, 120000);
    } else {
      await refreshMe();
      await refreshHealth();
    }
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = origText;
  }
});

$("refresh-runs-btn").addEventListener("click", () => refreshMe(false, { preserveRoute: true }));

// Delete Account (in Profile Settings)
$("delete-account-btn")?.addEventListener("click", async () => {
  if (!confirm("Disconnect this account and all linked sign-ins, and permanently wipe saved credentials and booking history?")) return;
  const btn = $("delete-account-btn");
  btn.disabled = true;
  hideAlert("profile-alert");
  try {
    const delRes = await api("/api/me", { method: "DELETE" });
    if (delRes?.stats) applyHealthMeta(delRes);
    renderLoggedOut("/");
    await refreshHealth();
    showAlert("auth-alert", "Your account and linked sign-ins were disconnected and wiped.", "success");
  } catch (err) {
    showAlert("profile-alert", err.message || "Could not disconnect this account. Please try again.", "error");
  } finally {
    btn.disabled = false;
  }
});

function applyHealthMeta(data) {
  const total = Number(data.stats?.total_students ?? 0);
  if ($("enrolled-count-num")) {
    $("enrolled-count-num").textContent = String(total);
  }
  if ($("db-warning-banner")) {
    const showDbWarning = data.runtime === "vercel" && data.database_persistent === false;
    $("db-warning-banner").classList.toggle("hidden", !showDbWarning);
  }
}

async function refreshHealth() {
  try {
    const data = await api("/api/health");
    applyHealthMeta(data);
  } catch {
    // ignore transient poll error
  }
}

async function refreshMe(checkAuthStatus = false, { preserveRoute = true } = {}) {
  try {
    if (checkAuthStatus) {
      const auth = await api("/api/auth/status");
      if (!auth.authenticated) {
        renderLoggedOut();
        return;
      }
    }
    const data = await api("/api/me");
    renderDashboard(data, { animate: currentRoute !== "/dashboard" && currentRoute !== "/profile", preserveRoute });
  } catch {
    renderLoggedOut();
  }
}

async function loadInitialState() {
  const rawPath = window.location.pathname;
  const bootRoute = routeFromPath(rawPath);
  playMealLoadingAnimation(0);
  try {
    const data = await api("/api/bootstrap");
    applyHealthMeta(data);
    initialStateLoaded = true;
    if (data.authenticated && data.student) {
      if (bootRoute === "/profile") {
        activeProfileTab = profileTabFromPath(rawPath);
        renderDashboard(data, { animate: false, routeOverride: profilePathForTab(activeProfileTab) });
      } else {
        renderDashboard(data, { animate: false, routeOverride: "/dashboard" });
      }
    } else {
      renderLoggedOut(undefined, { animate: false });
    }
  } catch {
    initialStateLoaded = true;
    renderLoggedOut(undefined, { animate: false });
  } finally {
    stopMealLoadingAnimation();
  }
}

initCustomSelects();
initPasswordToggles();
setLoginMethod("mobile_sms");
setForgotMethod("mobile_sms");
const bootPath = routeFromPath(window.location.pathname);
if (bootPath !== "/dashboard" && bootPath !== "/profile") {
  showView(bootPath, { push: false, animate: false });
}
loadInitialState();

window.addEventListener("focus", () => refreshHealth());
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") refreshHealth();
});
setInterval(() => {
  if (document.visibilityState === "visible") refreshHealth();
}, 15000);
