const $ = (id) => document.getElementById(id);

let currentStudent = null;
let pollTimer = null;
let pollDeadlineTimer = null;
let manualRunPending = false;
let manualRunSawRunning = false;
let manualRunIdlePolls = 0;
let latestRunId = 0;
let manualRunStartId = 0;
let selectedLoginMethod = "mobile_sms";
let selectedForgotMethod = "mobile_sms";
let currentRoute = "/";
let dashboardSubView = "overview";
let activeProfileTab = "details";
let initialStateLoaded = false;
let enrollmentsOpen = false;
let enrollmentsPausedMessage =
  "New enrollments are stopped due to administrative concerns. We sincerely apologize for the inconvenience.";
let inviteRejectedMessage = "";
let activeInviteToken = null;
let pendingOtpSessionId = null;
let forgotOtpSessionId = null;
let reconnectOtpSessionId = null;
let linkLoginOtpSessionId = null;
let residenceChangeOtpSessionId = null;
let deleteAccountOtpSessionId = null;
let otpTimerInterval = null;
let holidayControlStudentId = null;
let holidayControlDate = "";
const customSelectUpdaters = new Map();

function shouldReduceMotion() {
  return Boolean(
    window.innerWidth <= 768
    || window.matchMedia?.(
      "(prefers-reduced-motion: reduce), (max-width: 768px), (hover: none) and (pointer: coarse)"
    )?.matches
  );
}

function initCustomSelects() {
  document.querySelectorAll("select").forEach((select, index) => {
    if (select.dataset.customized) return;
    select.dataset.customized = "1";
    if (select.required) {
      select.dataset.requiredCustom = "1";
      select.required = false;
    }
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
      if (open) {
        const rect = trigger.getBoundingClientRect();
        const spaceBelow = window.innerHeight - rect.bottom;
        const spaceAbove = rect.top;
        wrapper.classList.toggle("open-up", spaceBelow < 230 && spaceAbove > spaceBelow);
      } else {
        wrapper.classList.remove("open-up");
      }
      wrapper.classList.toggle("open", open);
      wrapper.closest(".prefs-box")?.classList.toggle("has-open-select", open);
      trigger.setAttribute("aria-expanded", String(open));
      if (!open && returnFocus) trigger.focus();
    };

    [...select.options].forEach((opt) => {
      if (opt.disabled) return;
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
    select.form?.addEventListener("reset", () => {
      requestAnimationFrame(syncFromSelect);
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
      if (e.relatedTarget && !wrapper.contains(e.relatedTarget)) {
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

function setStoredInviteToken(token) {
  activeInviteToken = token || null;
  try {
    if (activeInviteToken) {
      window.sessionStorage?.setItem("campusmeal_invite_token", activeInviteToken);
    } else {
      window.sessionStorage?.removeItem("campusmeal_invite_token");
    }
  } catch {
    // Ignore storage errors in private browsing.
  }
}

function getStoredInviteToken() {
  try {
    return window.sessionStorage?.getItem("campusmeal_invite_token") || "";
  } catch {
    return "";
  }
}

function startOtpCountdown(hintEl, seconds = 600, badgeEl = null, onExpire = null) {
  if (otpTimerInterval) clearInterval(otpTimerInterval);
  let remaining = seconds;
  const tick = () => {
    const safeRem = Math.max(0, remaining);
    const mins = String(Math.floor(safeRem / 60)).padStart(2, "0");
    const secs = String(safeRem % 60).padStart(2, "0");
    if (hintEl) hintEl.textContent = `OTP session active — expires in ${mins}:${secs}`;
    if (badgeEl) badgeEl.textContent = `${mins}:${secs}`;
    if (remaining <= 0) {
      clearInterval(otpTimerInterval);
      otpTimerInterval = null;
      if (hintEl) hintEl.textContent = "OTP session expired. Click Send OTP again.";
      if (badgeEl) badgeEl.textContent = "Expired";
      if (typeof onExpire === "function") onExpire();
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
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}

function showAlert(elId, message, type = "error") {
  const el = $(elId);
  el.textContent = message;
  const alertClass = {
    success: "alert-success",
    info: "alert-info",
    warning: "alert-warning",
  }[type] || "alert-error";
  el.className = `alert ${alertClass}`;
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
  if (trigger === "scheduled_book") return "Daily Auto-Booking";
  if (trigger === "scheduled_verify") return "8:00 PM Evening Check";
  if (trigger === "scheduled_catchup") return "Welcome Booking";
  return "Booked Manually";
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

let profileTabSwapTimer = null;

function setProfileTab(tab, { push = true, replace = false, animate = true, keepAlert = false } = {}) {
  const valid = ["details", "link", "settings", "security"].includes(tab) ? tab : "details";
  const tabChanged = activeProfileTab !== valid;
  activeProfileTab = valid;
  if (tabChanged && otpTimerInterval) {
    clearInterval(otpTimerInterval);
    otpTimerInterval = null;
  }
  if (!keepAlert && tabChanged) hideAlert("profile-alert");
  document.querySelectorAll(".profile-tab-btn").forEach((btn) => {
    const active = btn.dataset.profileTab === valid;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  if (profileTabSwapTimer) {
    clearTimeout(profileTabSwapTimer);
    profileTabSwapTimer = null;
  }
  const panels = Array.from(document.querySelectorAll("[data-profile-panel]"));
  const targetPanel = panels.find((panel) => panel.dataset.profilePanel === valid);
  const prevPanel = panels.find((panel) => !panel.classList.contains("hidden") && panel !== targetPanel);
  const cleanupPanels = () => {
    panels.forEach((panel) => {
      const active = panel.dataset.profilePanel === valid;
      panel.classList.remove("panel-leaving", "page-exit", "page-enter");
      panel.classList.toggle("hidden", !active);
    });
  };
  const reduceMotion = shouldReduceMotion();
  if (animate && tabChanged && !reduceMotion && prevPanel && targetPanel) {
    panels.forEach((panel) => {
      panel.classList.remove("panel-leaving", "page-exit", "page-enter");
      if (panel !== prevPanel && panel !== targetPanel) {
        panel.classList.add("hidden");
      }
    });
    prevPanel.classList.remove("hidden");
    prevPanel.classList.add("panel-leaving");
    targetPanel.classList.remove("hidden");
    void targetPanel.offsetWidth;
    targetPanel.classList.add("page-enter");
    profileTabSwapTimer = setTimeout(() => {
      cleanupPanels();
      profileTabSwapTimer = null;
    }, 280);
  } else {
    cleanupPanels();
    if (animate && !reduceMotion && tabChanged && targetPanel) {
      void targetPanel.offsetWidth;
      targetPanel.classList.add("page-enter");
    }
  }
  if (push && currentRoute === "/profile") {
    const nextUrl = profilePathForTab(valid);
    if (window.location.pathname !== nextUrl) {
      const fn = replace ? "replaceState" : "pushState";
      window.history[fn]({ route: "/profile", profileTab: valid }, "", nextUrl);
    }
  }
}

let mealStageTimer = null;
let mealSwapTimer = null;

function playMealLoadingAnimation(durationMs = 1150) {
  if (shouldReduceMotion()) return;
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

function toggleLeftMenu(forceOpen = null) {
  const drawer = $("left-menu-drawer");
  const backdrop = $("left-menu-backdrop");
  const toggleBtn = $("left-menu-toggle");
  if (!drawer || !backdrop || !toggleBtn) return;
  const shouldOpen = forceOpen !== null ? Boolean(forceOpen) : drawer.classList.contains("hidden");
  drawer.classList.toggle("hidden", !shouldOpen);
  backdrop.classList.toggle("hidden", !shouldOpen);
  toggleBtn.setAttribute("aria-expanded", String(shouldOpen));
}

function closeLeftMenu() {
  toggleLeftMenu(false);
}

function setDashboardSubView(view, { animate = false } = {}) {
  const prev = dashboardSubView;
  dashboardSubView = view === "history" ? "history" : "overview";
  const showHistory = dashboardSubView === "history";
  const kpi = $("dashboard-kpi-grid");
  const prefs = $("meal-preferences");
  const hist = $("booking-history");
  kpi?.classList.toggle("hidden", showHistory);
  prefs?.classList.toggle("hidden", showHistory);
  hist?.classList.toggle("hidden", !showHistory);
  [kpi, prefs, hist].forEach((el) => el?.classList.remove("page-enter"));
  const reduceMotion = shouldReduceMotion();
  if (animate && prev !== dashboardSubView && !reduceMotion) {
    const targets = showHistory ? [hist] : [kpi, prefs];
    targets.forEach((el) => {
      if (!el) return;
      void el.offsetWidth;
      el.classList.add("page-enter");
    });
  }
  setBookingHistoryOpen(showHistory);
  document.querySelectorAll("[data-drawer-action]").forEach((el) => {
    const act = el.dataset.drawerAction;
    el.classList.toggle("active", act === dashboardSubView);
  });
}

function setBookingHistoryOpen(open) {
  const panel = $("booking-history-panel");
  const btn = $("toggle-history-btn");
  const label = $("toggle-history-label");
  const refreshBtn = $("refresh-runs-btn");
  if (!panel || !btn || !label) return;
  panel.classList.toggle("hidden", !open);
  refreshBtn?.classList.toggle("hidden", !open);
  btn.setAttribute("aria-expanded", String(open));
  label.textContent = open ? "Hide Booking History" : "Show Booking History";
}

function clearDashboardDomVisuals() {
  closeLeftMenu();
  setDashboardSubView("overview");
  [
    "dash-name",
    "dash-residence-type",
    "profile-primary-ident",
    "profile-residence-readonly",
    "kpi-next-meal",
    "kpi-next-window",
    "kpi-diet",
    "kpi-meals-scope",
  ].forEach((id) => {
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
  $("residence-change-ident-wrap")?.classList.add("hidden");
  $("residence-change-verify-row")?.classList.add("hidden");
  $("delete-verify-box")?.classList.add("hidden");
  $("delete-ident-wrap")?.classList.add("hidden");
  $("delete-account-trigger")?.classList.remove("hidden");
  $("admin-invite-result")?.classList.add("hidden");
  $("admin-invite-alert")?.classList.add("hidden");
  $("holiday-stop-alert")?.classList.add("hidden");
  if ($("admin-invite-identifier")) $("admin-invite-identifier").value = "";
  if ($("admin-invite-url")) $("admin-invite-url").value = "";
  if ($("residence-change-identifier")) $("residence-change-identifier").value = "";
  if ($("delete-identifier")) $("delete-identifier").value = "";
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
  deleteAccountOtpSessionId = null;
  latestRunId = 0;
  manualRunStartId = 0;

  ["login-form", "enroll-form", "forgot-form", "profile-passphrase-form"].forEach((id) => {
    $(id)?.reset();
  });
  syncEnrollmentMealSelection();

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
  if ($("otp-timer-badge")) {
    $("otp-timer-badge").textContent = "10 min window";
  }
  if ($("forgot-otp-hint")) {
    $("forgot-otp-hint").textContent = "Use the mobile number or email registered on your SpaceBasic account.";
  }
  if ($("delete-otp-hint")) {
    $("delete-otp-hint").textContent = "OTP will be sent to your enrolled SpaceBasic account.";
  }
  hideAlert("auth-alert");
}

function showView(route, { push = true, replace = false, animate = true } = {}) {
  const normalized = routeFromPath(route);
  if (normalized === "/connect" && !enrollmentsOpen && !activeInviteToken) {
    const dest = currentStudent ? "/dashboard" : "/";
    const hadConnectUrl = window.location.pathname === "/connect" || currentRoute === "/connect";
    if (hadConnectUrl || !initialStateLoaded) {
      showView(dest, { push: true, replace: hadConnectUrl, animate: false });
    }
    openEnrollPausedModal();
    return;
  }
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
  if (profileTabSwapTimer) {
    clearTimeout(profileTabSwapTimer);
    profileTabSwapTimer = null;
  }
  // A route change cancels any in-flight profile panel transition and hides
  // inactive panels synchronously, so an old panel cannot remain layered over
  // the destination page during rapid navigation or mobile viewport changes.
  document.querySelectorAll("[data-profile-panel]").forEach((panel) => {
    panel.classList.remove("panel-leaving", "page-exit", "page-enter");
    panel.classList.toggle("hidden", panel.dataset.profilePanel !== activeProfileTab);
  });
  stopMealLoadingAnimation();

  const sections = {
    "/": $("landing-view"),
    "/connect": $("connect-view"),
    "/signin": $("signin-view"),
    "/forgot": $("forgot-view"),
    "/dashboard": $("dashboard-section"),
    "/profile": $("profile-section"),
  };
  const targetEl = sections[normalized];
  const prevEl = Object.values(sections).find((el) => el && !el.classList.contains("hidden") && el !== targetEl);

  const applySectionVisibility = (enterAnim, keepLeavingEl = null) => {
    Object.entries(sections).forEach(([key, el]) => {
      if (!el) return;
      const active = key === normalized;
      if (el === keepLeavingEl && !active) {
        el.classList.remove("page-enter", "page-exit", "hidden");
        el.classList.add("view-leaving");
        return;
      }
      el.classList.remove("view-leaving", "page-exit", "page-enter");
      el.classList.toggle("hidden", !active);
      if (active && enterAnim) {
        void el.offsetWidth;
        el.classList.add("page-enter");
      }
    });
    $("left-menu-toggle")?.classList.toggle("hidden", !currentStudent);
    $("enrolled-count-pill")?.classList.toggle("hidden", normalized !== "/" || Boolean(currentStudent));
    $("logout-btn")?.classList.toggle("hidden", !currentStudent);
    $("topbar-signin-btn")?.classList.toggle("hidden", Boolean(currentStudent) || normalized === "/signin");
    $("depth-grid-floor")?.classList.toggle("hidden", normalized !== "/dashboard");
    $("horizon-wave")?.classList.remove("hidden");
    $("horizon-wave")?.classList.toggle("is-connect", normalized === "/connect");
    $("invite-active-banner")?.classList.toggle("hidden", !(normalized === "/connect" && Boolean(activeInviteToken)));
    if (normalized === "/profile") {
      setProfileTab(activeProfileTab, { push: false, animate: !changed && enterAnim, keepAlert: true });
    }
    if (normalized === "/dashboard") {
      setDashboardSubView(dashboardSubView);
    }
    if (!currentStudent) {
      clearDashboardDomVisuals();
    }
  };

  hideAlert("auth-alert");
  if (changed && initialStateLoaded && normalized === "/" && !currentStudent) {
    refreshHealth();
  }
  const reduceMotion = shouldReduceMotion();
  if (changed && animate && window.scrollY > 24) {
    window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
  }
  if (animate && changed && !reduceMotion && prevEl && targetEl) {
    applySectionVisibility(true, prevEl);
    mealSwapTimer = setTimeout(() => {
      prevEl.classList.remove("view-leaving", "page-exit", "page-enter");
      if (currentRoute !== Object.keys(sections).find((k) => sections[k] === prevEl)) {
        prevEl.classList.add("hidden");
      }
      mealSwapTimer = null;
    }, 215);
    return;
  }
  applySectionVisibility(animate && changed && !reduceMotion);
}

function loginMethodLabel(method) {
  if (method === "mobile_sms") return "Mobile No (SMS OTP)";
  if (method === "mobile_whatsapp") return "Mobile No (WhatsApp OTP)";
  if (method === "email_otp") return "Email OTP";
  return "SpaceBasic Session (OTP)";
}

function maskIdentifier(val) {
  const raw = String(val || "").trim();
  if (!raw) return "—";
  if (raw.startsWith("anon_")) {
    return "Private ID (Protected)";
  }
  if (raw.includes("@")) {
    const [local, domain] = raw.split("@", 2);
    if (!domain) return raw;
    return `${local.slice(0, 1)}•••@${domain}`;
  }
  const digits = raw.replace(/\D/g, "");
  if (digits.length >= 10) {
    return `+91 •••• ${digits.slice(-4)}`;
  }
  return raw;
}

function formatDietLabel(priority) {
  const names = { non_veg: "Non-Veg", eggetarian: "Egg", veg: "Veg" };
  const list = Array.isArray(priority) && priority.length ? priority : ["non_veg", "eggetarian", "veg"];
  return list.map((item) => names[item] || item).join(" → ");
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
  const completedManualRun = (runs || []).find((run) =>
    run.trigger_type === "manual_test"
    && Number(run.id) > manualRunStartId
    && run.status !== "running"
  );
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
    empty.className = "muted m-0";
    empty.textContent =
      'No successful meal bookings recorded yet. Click "Run Booking Now" or wait for the next scheduled booking run.';
    container.appendChild(empty);
  } else {
    const frag = document.createDocumentFragment();
    bookedRuns.forEach((run) => {
      const item = document.createElement("article");
      item.className = "run-item";

      const info = document.createElement("div");
      info.className = "run-info";
      const title = document.createElement("span");
      title.className = "run-title";
      title.textContent = triggerLabel(run.trigger_type);

      const meta = document.createElement("span");
      meta.className = "run-meta";
      meta.textContent = formatIST(run.finished_at || run.started_at);

      const msg = document.createElement("p");
      msg.className = "run-msg";
      msg.textContent = String(run.message || "");

      info.appendChild(title);
      info.appendChild(meta);
      info.appendChild(msg);

      const pill = document.createElement("span");
      pill.className = "pill pill-success";
      pill.textContent = "Booked";

      item.appendChild(info);
      item.appendChild(pill);
      frag.appendChild(item);
    });
    container.appendChild(frag);
  }

  if (hasRunning) {
    if (manualRunPending) {
      manualRunSawRunning = true;
      manualRunIdlePolls = 0;
    }
    if (!pollTimer) {
      pollTimer = setInterval(refreshMe, 4000);
    }
    if (pollDeadlineTimer) {
      clearTimeout(pollDeadlineTimer);
      pollDeadlineTimer = null;
    }
  } else if (manualRunPending && completedManualRun) {
    manualRunPending = false;
    manualRunSawRunning = false;
    manualRunIdlePolls = 0;
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    if (pollDeadlineTimer) {
      clearTimeout(pollDeadlineTimer);
      pollDeadlineTimer = null;
    }
    const outcome = completedManualRun.status === "success"
      ? "success"
      : completedManualRun.status === "error" || completedManualRun.status === "partial"
        ? "error"
        : "warning";
    showAlert("dash-alert", completedManualRun.message || "Booking run completed.", outcome);
  } else if (manualRunPending) {
    manualRunIdlePolls += 1;
    if (manualRunSawRunning || manualRunIdlePolls >= 5) {
      manualRunPending = false;
      manualRunSawRunning = false;
      manualRunIdlePolls = 0;
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = null;
      if (pollDeadlineTimer) {
        clearTimeout(pollDeadlineTimer);
        pollDeadlineTimer = null;
      }
      showAlert(
        "dash-alert",
        "Check completed — no new bookings were needed (all eligible meals are already confirmed or up to date).",
        "success",
      );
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
  const residenceLabels = {
    v_hostel: "V Hostel",
    day_scholar: "Day Scholar",
    outside_hostel_pg: "Outside Hostel / PG",
  };
  if ($("profile-name")) $("profile-name").value = currentStudent.full_name || "";
  if ($("profile-residence-readonly")) {
    $("profile-residence-readonly").textContent = residenceLabels[currentStudent.residence_type] || "Not set";
  }
  if ($("profile-primary-ident")) {
    $("profile-primary-ident").textContent = `${maskIdentifier(ident)} • ${loginMethodLabel(currentStudent.login_method)}`;
  }
  const linkedList = $("profile-linked-list");
  if (linkedList) {
    linkedList.textContent = "";
    loginIdentifiers.forEach((item) => {
      const chip = document.createElement("span");
      chip.className = "pill pill-enrolled";
      chip.textContent = maskIdentifier(item);
      linkedList.appendChild(chip);
    });
  }
  if ($("profile-status-pill")) {
    const isConnected = currentStudent.connection_status !== "reauth_required";
    $("profile-status-pill").textContent = !isConnected
      ? "Reconnect Needed"
      : currentStudent.is_active
      ? "Active"
      : "Paused";
    $("profile-status-pill").className = `pill ${
      !isConnected ? "pill-danger" : currentStudent.is_active ? "pill-success" : "pill-warning"
    }`;
  }
  renderMealSelection("profile", currentStudent);
  if ($("profile-residence-type")) {
    $("profile-residence-type").value = currentStudent.residence_type || "";
    customSelectUpdaters.get("profile-residence-type")?.();
  }
  residenceChangeOtpSessionId = null;
  deleteAccountOtpSessionId = null;
  $("residence-change-otp")?.classList.add("hidden");
  $("residence-change-ident-wrap")?.classList.toggle("hidden", !ident.startsWith("anon_"));
  $("residence-change-verify-row")?.classList.add("hidden");
  $("delete-verify-box")?.classList.add("hidden");
  $("delete-ident-wrap")?.classList.toggle("hidden", !ident.startsWith("anon_"));
  $("delete-account-trigger")?.classList.remove("hidden");
  if ($("residence-change-identifier")) $("residence-change-identifier").value = "";
  if ($("residence-change-otp-code")) $("residence-change-otp-code").value = "";
  if ($("delete-identifier")) $("delete-identifier").value = "";
  if ($("delete-passphrase")) $("delete-passphrase").value = "";
  if ($("delete-otp")) $("delete-otp").value = "";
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

  const badge = $("dash-active-badge");
  badge.textContent = currentStudent.is_active ? "Active" : "Paused";
  badge.className = `pill ${currentStudent.is_active ? "pill-success" : "pill-warning"}`;

  const connBadge = $("dash-conn-badge");
  const isConnected = currentStudent.connection_status !== "reauth_required";
  if (connBadge) {
    connBadge.textContent = "Reconnect Required";
    connBadge.className = "pill pill-danger";
    connBadge.classList.toggle("hidden", isConnected);
  }
  $("reconnect-card").classList.toggle("hidden", isConnected);
  const reconnMethod = ["mobile_sms", "mobile_whatsapp", "email_otp"].includes(currentStudent.login_method)
    ? currentStudent.login_method
    : "mobile_sms";
  $("reconn-method").value = reconnMethod;
  customSelectUpdaters.get("reconn-method")?.();
  const safePrefillIdent = ident && !String(ident).startsWith("anon_") ? ident : "";
  $("reconn-identifier").value = safePrefillIdent;

  $("toggle-active-btn").textContent = currentStudent.is_active
    ? "Pause Auto-Booking"
    : "Resume Auto-Booking";

  const sched = data.schedule || {};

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

  // Populate 2-Tile Enhanced 3D KPI Row
  const lunchOnly = ["day_scholar", "outside_hostel_pg"].includes(currentStudent.residence_type);
  const activeMeals = lunchOnly
    ? ["Lunch"]
    : [
        currentStudent.book_breakfast ? "Breakfast" : null,
        currentStudent.book_lunch ? "Lunch" : null,
        currentStudent.book_dinner ? "Dinner" : null,
      ].filter(Boolean);
  if ($("kpi-next-meal")) {
    $("kpi-next-meal").textContent = activeMeals.length === 3 ? "Breakfast · Lunch · Dinner" : activeMeals.join(" · ") || "No meals selected";
  }
  if ($("kpi-next-window")) {
    $("kpi-next-window").textContent = currentStudent.is_active
      ? `Next check at ${formatIST(sched.next_booking_ist)}`
      : "Auto-booking is paused";
  }
  if ($("kpi-diet")) {
    $("kpi-diet").textContent = formatDietLabel(currentStudent.diet_priority);
  }
  if ($("kpi-meals-scope")) {
    const scope = lunchOnly
      ? currentStudent.residence_type === "outside_hostel_pg"
        ? "Lunch only (Mon–Fri)"
        : "Lunch only (Mon–Sat)"
      : activeMeals.length === 3
      ? "All 3 meals"
      : `${activeMeals.length} meal${activeMeals.length === 1 ? "" : "s"} selected`;
    $("kpi-meals-scope").textContent = currentStudent.verify_enabled ? `${scope} · 8 PM check on` : scope;
  }

  renderProfileSection(data);
  renderRuns(data.runs || []);
  void refreshHolidayBookingControl();
}

function todayISTDate() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function nextISTDate() {
  const todayIso = todayISTDate();
  const [y, m, d] = todayIso.split("-").map(Number);
  const tomorrow = new Date(Date.UTC(y, m - 1, d));
  tomorrow.setUTCDate(tomorrow.getUTCDate() + 1);
  return tomorrow.toISOString().slice(0, 10);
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

function setHolidayPresetVisual(preset) {
  const pills = $("holiday-date-pills");
  const idx = preset === "today" ? "0" : preset === "custom" ? "2" : "1";
  if (pills) pills.dataset.activeIndex = idx;
  document.querySelectorAll(".holiday-date-preset").forEach((btn) => {
    const active = btn.dataset.datePreset === preset;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", String(active));
  });
}

function syncHolidayDateControls(selectedDate, todayDate, tomorrowDate, maxDate) {
  const picker = $("holiday-date-picker");
  if (picker) {
    if (todayDate) picker.min = todayDate;
    if (maxDate) picker.max = maxDate;
    picker.value = selectedDate;
  }
  const activePreset =
    selectedDate === todayDate
      ? "today"
      : selectedDate === tomorrowDate
      ? "tomorrow"
      : "custom";
  setHolidayPresetVisual(activePreset);
}

function renderHolidayBookingControl(state) {
  const card = $("holiday-stop-card");
  const stopBtn = $("holiday-stop-btn");
  const resumeBtn = $("holiday-resume-btn");
  const dateLabel = holidayDateLabel(state.booking_date);
  const todayDate = state.today_date || todayISTDate();
  const tomorrowDate = state.tomorrow_date || nextISTDate();
  const maxDate = state.max_date || "";
  holidayControlDate = state.booking_date;

  card.classList.remove("hidden");
  syncHolidayDateControls(state.booking_date, todayDate, tomorrowDate, maxDate);

  const anyPaused = Boolean(state.any_paused ?? state.paused);
  const dsPaused = Boolean(state.day_scholar_paused);
  const pgPaused = Boolean(state.outside_hostel_pg_paused);
  const pausedMeals = Array.isArray(state.paused_meals) ? state.paused_meals : [];

  if ($("holiday-scope-day-scholar")) {
    $("holiday-scope-day-scholar").checked = anyPaused ? dsPaused : true;
  }
  if ($("holiday-scope-outside-pg")) {
    $("holiday-scope-outside-pg").checked = anyPaused ? pgPaused : true;
  }
  for (const meal of ["breakfast", "lunch", "dinner"]) {
    const cb = $(`holiday-meal-${meal}`);
    if (cb) {
      cb.checked = anyPaused && pausedMeals.length ? pausedMeals.includes(meal) : true;
    }
  }

  stopBtn.dataset.paused = String(anyPaused);
  stopBtn.textContent = anyPaused ? "Update Stop Settings" : "Stop Selected Bookings";
  stopBtn.className = "btn btn-danger";
  stopBtn.disabled = false;
  if (resumeBtn) {
    resumeBtn.classList.toggle("hidden", !anyPaused);
    resumeBtn.disabled = false;
  }

  const groupDesc = [
    dsPaused ? "Day Scholar" : null,
    pgPaused ? "Outside Hostel / PG" : null,
  ].filter(Boolean).join(" & ");
  const mealDesc = !pausedMeals.length || pausedMeals.length >= 3
    ? "all meals"
    : pausedMeals.map((m) => m[0].toUpperCase() + m.slice(1)).join(", ");
  const dateTag =
    state.booking_date === todayDate
      ? `Today (${dateLabel})`
      : state.booking_date === tomorrowDate
      ? `Tomorrow (${dateLabel})`
      : dateLabel;

  $("holiday-stop-status").textContent = anyPaused
    ? `${groupDesc || "Selected groups"} stopped (${mealDesc}) for ${dateTag}.`
    : `Upcoming booking is active for ${dateTag}.`;

  const chipsWrap = $("holiday-overview-chips");
  if (chipsWrap) {
    chipsWrap.textContent = "";
    const chipItems = [];
    const seenDates = new Set();
    const addOverview = (label, itemState) => {
      if (!itemState?.booking_date || seenDates.has(itemState.booking_date)) return;
      seenDates.add(itemState.booking_date);
      chipItems.push({ label, itemState });
    };
    if (state.today) addOverview("Today", state.today);
    if (state.tomorrow) addOverview("Tomorrow", state.tomorrow);
    if (Array.isArray(state.upcoming)) {
      state.upcoming.forEach((u) => addOverview(u.booking_date, u));
    }
    chipItems.forEach(({ label, itemState }) => {
      const chip = document.createElement("button");
      chip.type = "button";
      const isPaused = Boolean(itemState.any_paused ?? (itemState.day_scholar_paused || itemState.outside_hostel_pg_paused));
      const isSelected = itemState.booking_date === state.booking_date;
      chip.className = `pill holiday-chip-btn ${isPaused ? "pill-warning" : "pill-success"} ${isSelected ? "is-selected" : ""}`;
      const mList = Array.isArray(itemState.paused_meals) ? itemState.paused_meals : [];
      const suffix = !isPaused
        ? "Active"
        : mList.length >= 3 || !mList.length
        ? "Stopped (All)"
        : `Stopped (${mList.map((m) => m[0].toUpperCase() + m.slice(1)).join("/")})`;
      chip.textContent = `${label}: ${suffix}`;
      chip.addEventListener("click", () => {
        void loadHolidayBookingDate(itemState.booking_date);
      });
      chipsWrap.appendChild(chip);
    });
  }
}

let holidayLoadSeq = 0;

async function loadHolidayBookingDate(targetDate) {
  const seq = ++holidayLoadSeq;
  $("holiday-stop-alert").className = "alert hidden mt-12";
  try {
    const query = targetDate ? `?booking_date=${encodeURIComponent(targetDate)}` : "";
    const state = await api(`/api/admin/holiday-booking${query}`);
    if (seq !== holidayLoadSeq) return;
    if (state?.available) {
      renderHolidayBookingControl(state);
    }
  } catch (err) {
    if (seq !== holidayLoadSeq) return;
    if ($("holiday-date-picker") && holidayControlDate) {
      $("holiday-date-picker").value = holidayControlDate;
    }
    const alert = $("holiday-stop-alert");
    alert.textContent = err.message;
    alert.className = "alert alert-error mt-12";
  }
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
  const expectedDate = holidayControlDate || nextISTDate();
  if (!force && holidayControlStudentId === studentId && holidayControlDate === expectedDate && !card.classList.contains("hidden")) {
    return;
  }
  holidayControlStudentId = studentId;
  card.classList.add("hidden");
  try {
    const query = holidayControlDate ? `?booking_date=${encodeURIComponent(holidayControlDate)}` : "";
    const state = await api(`/api/admin/holiday-booking${query}`);
    if (currentStudent?.id !== studentId || !state.available) return;
    renderHolidayBookingControl(state);
  } catch {
    if (currentStudent?.id === studentId) card.classList.add("hidden");
  }
}

document.querySelectorAll(".holiday-date-preset").forEach((btn) => {
  btn.addEventListener("click", () => {
    const preset = btn.dataset.datePreset;
    if (preset === "today") {
      setHolidayPresetVisual(preset);
      const target = todayISTDate();
      if ($("holiday-date-picker")) $("holiday-date-picker").value = target;
      void loadHolidayBookingDate(target);
    } else if (preset === "tomorrow") {
      setHolidayPresetVisual(preset);
      const target = nextISTDate();
      if ($("holiday-date-picker")) $("holiday-date-picker").value = target;
      void loadHolidayBookingDate(target);
    } else {
      const picker = $("holiday-date-picker");
      picker?.focus();
      try {
        picker?.showPicker?.();
      } catch {
        // Browsers that restrict programmatic showPicker still focus the input cleanly.
      }
    }
  });
});

$("holiday-date-picker")?.addEventListener("change", () => {
  const picker = $("holiday-date-picker");
  const val = picker?.value || "";
  if (val) {
    void loadHolidayBookingDate(val);
  } else if (picker && holidayControlDate) {
    picker.value = holidayControlDate;
  }
});

$("holiday-meals-all-btn")?.addEventListener("click", () => {
  for (const meal of ["breakfast", "lunch", "dinner"]) {
    const cb = $(`holiday-meal-${meal}`);
    if (cb) cb.checked = true;
  }
});

async function submitHolidayBookingUpdate(paused) {
  const stopBtn = $("holiday-stop-btn");
  const resumeBtn = $("holiday-resume-btn");
  stopBtn.disabled = true;
  if (resumeBtn) resumeBtn.disabled = true;
  $("holiday-stop-alert").className = "alert hidden mt-12";

  const targetDate = $("holiday-date-picker")?.value || holidayControlDate || nextISTDate();
  const dsChecked = Boolean($("holiday-scope-day-scholar")?.checked);
  const pgChecked = Boolean($("holiday-scope-outside-pg")?.checked);
  const selectedMeals = ["breakfast", "lunch", "dinner"].filter((meal) => $(`holiday-meal-${meal}`)?.checked);

  try {
    if (paused) {
      if (!dsChecked && !pgChecked) {
        throw new Error("Select Day Scholar, Outside / PG, or both.");
      }
      if (!selectedMeals.length) {
        throw new Error("Select at least one meal to stop.");
      }
    }
    const payload = paused
      ? {
          paused: true,
          booking_date: targetDate,
          day_scholar_paused: dsChecked,
          outside_hostel_pg_paused: pgChecked,
          meals: selectedMeals,
        }
      : {
          paused: false,
          booking_date: targetDate,
          day_scholar_paused: false,
          outside_hostel_pg_paused: false,
        };
    const state = await api("/api/admin/holiday-booking", {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    renderHolidayBookingControl(state);
    const alert = $("holiday-stop-alert");
    alert.textContent = state.message;
    alert.className = "alert alert-success mt-12";
  } catch (err) {
    stopBtn.disabled = false;
    if (resumeBtn) resumeBtn.disabled = false;
    const alert = $("holiday-stop-alert");
    alert.textContent = err.message;
    alert.className = "alert alert-error mt-12";
  }
}

$("holiday-stop-btn")?.addEventListener("click", () => void submitHolidayBookingUpdate(true));
$("holiday-resume-btn")?.addEventListener("click", () => void submitHolidayBookingUpdate(false));

$("admin-invite-btn")?.addEventListener("click", async () => {
  const btn = $("admin-invite-btn");
  const alertEl = $("admin-invite-alert");
  alertEl.className = "alert hidden";
  btn.disabled = true;
  try {
    const res = await api("/api/admin/enrollment-invite", {
      method: "POST",
      body: JSON.stringify({
        identifier: $("admin-invite-identifier")?.value.trim() || "",
        expires_hours: 24,
      }),
    });
    if ($("admin-invite-url")) $("admin-invite-url").value = res.invite_url || "";
    $("admin-invite-result")?.classList.remove("hidden");
    alertEl.textContent = res.locked_to_account
      ? "Single-use 1-on-1 link ready (locked to that identifier, expires after 1 use or 24h)."
      : "Single-use 1-on-1 link ready (expires after 1 enrollment or 24h).";
    alertEl.className = "alert alert-success";
  } catch (err) {
    alertEl.textContent = err.message;
    alertEl.className = "alert alert-error";
  } finally {
    btn.disabled = false;
  }
});

$("admin-invite-copy-btn")?.addEventListener("click", async () => {
  const url = $("admin-invite-url")?.value || "";
  if (!url) return;
  try {
    await navigator.clipboard.writeText(url);
    const btn = $("admin-invite-copy-btn");
    const orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = orig; }, 1600);
  } catch {
    $("admin-invite-url")?.select();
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
  manualRunSawRunning = false;
  manualRunIdlePolls = 0;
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
  document.querySelectorAll(".method-btn[data-method]").forEach((b) => {
    const active = b.dataset.method === selectedLoginMethod;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });

  $("otp-code-row").classList.add("hidden");
  $("enroll-otp-code").value = "";
  if (prevWasEmail !== isEmailOtp && $("enroll-otp-identifier")) {
    $("enroll-otp-identifier").value = "";
  }
  if ($("otp-sent-hint")) {
    $("otp-sent-hint").textContent = "We only save your SpaceBasic OTP session token, never a password.";
  }
  if ($("otp-timer-badge")) {
    $("otp-timer-badge").textContent = "10 min window";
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
    const active = b.dataset.method === selectedForgotMethod;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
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

document.querySelectorAll(".method-btn[data-method]").forEach((btn) => {
  btn.addEventListener("click", () => setLoginMethod(btn.dataset.method));
});
document.querySelectorAll(".forgot-method-btn").forEach((btn) => {
  btn.addEventListener("click", () => setForgotMethod(btn.dataset.method));
});

// Page Navigation Buttons & Left Menu Drawer
$("brand-home-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  closeLeftMenu();
  if (currentStudent) setDashboardSubView("overview");
  showView(currentStudent ? "/dashboard" : "/");
});
$("topbar-signin-btn")?.addEventListener("click", () => showView("/signin"));
$("left-menu-toggle")?.addEventListener("click", () => toggleLeftMenu());
$("left-menu-close")?.addEventListener("click", () => closeLeftMenu());
$("left-menu-backdrop")?.addEventListener("click", () => closeLeftMenu());
document.querySelectorAll("[data-drawer-action]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const action = btn.dataset.drawerAction;
    document.querySelectorAll("[data-drawer-action]").forEach((el) => {
      el.classList.toggle("active", el === btn);
    });
    closeLeftMenu();
    if (!currentStudent) return showView("/signin");
    if (action === "overview") {
      const sameRoute = currentRoute === "/dashboard";
      setDashboardSubView("overview", { animate: sameRoute });
      showView("/dashboard");
    } else if (action === "history") {
      const sameRoute = currentRoute === "/dashboard";
      setDashboardSubView("history", { animate: sameRoute });
      showView("/dashboard");
    } else if (action === "profile") {
      if (currentRoute === "/profile") {
        setProfileTab("details", { push: true, animate: true });
      } else {
        activeProfileTab = "details";
        showView("/profile/details");
      }
    } else if (action === "link") {
      if (currentRoute === "/profile") {
        setProfileTab("link", { push: true, animate: true });
      } else {
        activeProfileTab = "link";
        showView("/profile/link");
      }
    }
  });
});
$("history-back-btn")?.addEventListener("click", () => setDashboardSubView("overview", { animate: true }));
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeLeftMenu();
    closeEnrollPausedModal();
  }
});

function openEnrollPausedModal(customMessage = "") {
  const modal = $("enroll-paused-modal");
  if (!modal) return;
  const msg = customMessage || inviteRejectedMessage || enrollmentsPausedMessage;
  if ($("enroll-paused-desc") && msg) {
    $("enroll-paused-desc").textContent = msg;
  }
  modal.classList.remove("hidden");
  $("enroll-paused-signin-btn")?.focus();
}

function closeEnrollPausedModal() {
  inviteRejectedMessage = "";
  $("enroll-paused-modal")?.classList.add("hidden");
}

$("enroll-paused-close-btn")?.addEventListener("click", closeEnrollPausedModal);
$("enroll-paused-x-btn")?.addEventListener("click", closeEnrollPausedModal);
$("enroll-paused-modal")?.addEventListener("click", (e) => {
  if (e.target === $("enroll-paused-modal")) closeEnrollPausedModal();
});
$("enroll-paused-signin-btn")?.addEventListener("click", () => {
  closeEnrollPausedModal();
  showView("/signin");
});

$("profile-back-btn")?.addEventListener("click", () => showView("/dashboard"));
document.querySelectorAll(".profile-tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => setProfileTab(btn.dataset.profileTab, { push: true, animate: true }));
});
$("go-connect-btn")?.addEventListener("click", () => {
  if (!enrollmentsOpen && !activeInviteToken) return openEnrollPausedModal();
  showView("/connect");
});
$("go-signin-btn")?.addEventListener("click", () => showView("/signin"));
$("connect-back-btn")?.addEventListener("click", () => showView("/"));
$("connect-to-signin-btn")?.addEventListener("click", () => showView("/signin"));
$("signin-back-btn")?.addEventListener("click", () => showView("/"));
$("signin-to-connect-btn")?.addEventListener("click", () => {
  if (!enrollmentsOpen && !activeInviteToken) return openEnrollPausedModal();
  showView("/connect");
});
$("go-forgot-btn")?.addEventListener("click", () => {
  setForgotMethod(selectedForgotMethod);
  if ($("login-identifier")?.value.trim() && $("forgot-identifier")) {
    $("forgot-identifier").value = $("login-identifier").value.trim();
  }
  showView("/forgot");
});
$("forgot-back-btn")?.addEventListener("click", () => showView("/signin"));
$("forgot-to-connect-btn")?.addEventListener("click", () => {
  if (!enrollmentsOpen && !activeInviteToken) return openEnrollPausedModal();
  showView("/connect");
});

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
  showView("/dashboard", { push: true, replace: true });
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
        ...(activeInviteToken ? { invite_token: activeInviteToken } : {}),
      }),
    });
    pendingOtpSessionId = res.otp_session_id;
    $("otp-code-row").classList.remove("hidden");
    startOtpCountdown($("otp-sent-hint"), 600, $("otp-timer-badge"), () => {
      pendingOtpSessionId = null;
    });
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
    startOtpCountdown($("forgot-otp-hint"), 600, null, () => {
      forgotOtpSessionId = null;
    });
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
  if (newPass.length < 6) {
    showAlert("auth-alert", "Please create a dashboard passphrase with at least 6 characters.");
    $("forgot-new-passphrase")?.focus();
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
    await refreshHealth({ force: true });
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
    const residenceType = $("enroll-residence-type")?.value || "";
    if (!residenceType) {
      $("enroll-residence-type")
        ?.closest(".field")
        ?.querySelector(".custom-select-trigger")
        ?.focus();
      throw new Error("Please select your residence type.");
    }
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
        ...(activeInviteToken ? { invite_token: activeInviteToken } : {}),
      }),
    });
    setStoredInviteToken(null);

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
    await refreshHealth({ force: true });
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
    setStoredInviteToken(null);
    renderLoggedOut("/");
  }
});

// Reconnect OTP inside Dashboard (auto-opened when session needs reauth or via Profile -> Security)
$("reconn-send-btn").addEventListener("click", async () => {
  hideAlert("dash-alert");
  const method = $("reconn-method").value;
  const identifier = $("reconn-identifier").value.trim();
  if (!identifier) {
    showAlert("dash-alert", "Please enter your SpaceBasic Email or Mobile Number first.");
    $("reconn-identifier")?.focus();
    return;
  }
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

$("reconn-method")?.addEventListener("change", () => {
  reconnectOtpSessionId = null;
  if ($("reconn-otp-code")) $("reconn-otp-code").value = "";
  $("reconn-verify-row")?.classList.add("hidden");
});

$("reconn-verify-btn").addEventListener("click", async () => {
  hideAlert("dash-alert");
  if (!reconnectOtpSessionId) {
    showAlert("dash-alert", "Request a reconnect OTP first.");
    return;
  }
  const otpCode = $("reconn-otp-code").value.trim();
  if (!otpCode) {
    showAlert("dash-alert", "Please enter the OTP code received from SpaceBasic.");
    $("reconn-otp-code")?.focus();
    return;
  }
  const btn = $("reconn-verify-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/me/reconnect-otp", {
      method: "POST",
      body: JSON.stringify({
        otp_session_id: reconnectOtpSessionId,
        otp_code: otpCode,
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

$("link-login-method")?.addEventListener("change", () => {
  linkLoginOtpSessionId = null;
  if ($("link-login-otp")) $("link-login-otp").value = "";
  $("link-login-verify-row")?.classList.add("hidden");
});

$("link-login-verify-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  if (!linkLoginOtpSessionId) {
    showAlert("profile-alert", "Request a verification OTP first.");
    return;
  }
  const linkOtp = $("link-login-otp")?.value.trim() || "";
  const linkPass = $("link-login-passphrase")?.value || "";
  if (!linkOtp) {
    showAlert("profile-alert", "Please enter the OTP code received from SpaceBasic.");
    $("link-login-otp")?.focus();
    return;
  }
  if (!linkPass) {
    showAlert("profile-alert", "Please enter your CampusMeal dashboard passphrase.");
    $("link-login-passphrase")?.focus();
    return;
  }
  const btn = $("link-login-verify-btn");
  btn.disabled = true;
  try {
    const res = await api("/api/me/link-login-identifier", {
      method: "POST",
      body: JSON.stringify({
        otp_session_id: linkLoginOtpSessionId,
        otp_code: linkOtp,
        login_method: $("link-login-method").value,
        identifier: $("link-login-identifier").value.trim(),
        dashboard_passphrase: linkPass,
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
    const isZeroPii = String(currentStudent?.login_identifier || "").startsWith("anon_");
    const submittedIdent = $("residence-change-identifier")?.value.trim() || "";
    if (isZeroPii && !submittedIdent) {
      showAlert("profile-alert", "Enter your enrolled SpaceBasic email or mobile number.");
      $("residence-change-identifier")?.focus();
      btn.disabled = false;
      return;
    }
    const result = await api("/api/me/residence-type/otp/start", {
      method: "POST",
      ...(submittedIdent ? { body: JSON.stringify({ identifier: submittedIdent }) } : {}),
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
  const resOtp = $("residence-change-otp-code")?.value.trim() || "";
  if (!resOtp) {
    showAlert("profile-alert", "Please enter the OTP code received from SpaceBasic.");
    $("residence-change-otp-code")?.focus();
    return;
  }
  const btn = $("residence-change-verify-btn");
  btn.disabled = true;
  try {
    const submittedIdent = $("residence-change-identifier")?.value.trim() || "";
    const result = await api("/api/me/residence-type", {
      method: "POST",
      body: JSON.stringify({
        residence_type: $("profile-residence-type").value,
        otp_session_id: residenceChangeOtpSessionId,
        otp_code: resOtp,
        ...(submittedIdent ? { identifier: submittedIdent } : {}),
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
    document.querySelectorAll("#profile-passphrase-form .pw-toggle").forEach((toggleBtn) => {
      toggleBtn.textContent = "Show";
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
    const rawIdent = currentStudent?.login_identifier || currentStudent?.spacebasic_email || "";
    $("reconn-identifier").value = rawIdent && !String(rawIdent).startsWith("anon_") ? rawIdent : "";
    $("reconnect-card")?.scrollIntoView({ behavior: "smooth", block: "center" });
  }, 290);
});

// Save preferences
$("prefs-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert("dash-alert");
  const submitBtn = $("prefs-form")?.querySelector('button[type="submit"]');
  if (submitBtn) submitBtn.disabled = true;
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
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});

// Pause / Resume
$("toggle-active-btn").addEventListener("click", async () => {
  if (!currentStudent) return;
  hideAlert("dash-alert");
  const btn = $("toggle-active-btn");
  btn.disabled = true;
  try {
    await api("/api/me/preferences", {
      method: "PATCH",
      body: JSON.stringify({ is_active: !currentStudent.is_active }),
    });
    await refreshMe();
    await refreshHealth({ force: true });
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  } finally {
    btn.disabled = false;
  }
});

// Run Now
$("run-now-btn").addEventListener("click", async () => {
  hideAlert("dash-alert");
  const btn = $("run-now-btn");
  const labelEl = btn.querySelector("span") || btn;
  const origText = labelEl.textContent;
  btn.disabled = true;
  labelEl.textContent = "Checking & Booking...";
  try {
    const res = await api("/api/me/run-now", { method: "POST" });
    manualRunStartId = latestRunId;
    manualRunPending = Boolean(res.queued);
    manualRunSawRunning = false;
    manualRunIdlePolls = 0;
    const resultType = res.queued
      ? "info"
      : res.status === "success"
        ? "success"
        : res.status === "error" || res.status === "partial"
          ? "error"
          : "warning";
    showAlert("dash-alert", res.message, resultType);
    if (res.queued) {
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = setInterval(refreshMe, 3000);
      await new Promise((resolve) => setTimeout(resolve, 500));
      await refreshMe();
      if (pollDeadlineTimer) clearTimeout(pollDeadlineTimer);
      pollDeadlineTimer = setTimeout(() => {
        manualRunPending = false;
        manualRunSawRunning = false;
        manualRunIdlePolls = 0;
        if (pollTimer) clearInterval(pollTimer);
        pollTimer = null;
        pollDeadlineTimer = null;
      }, 120000);
    } else {
      await refreshMe();
      await refreshHealth({ force: true });
    }
  } catch (err) {
    showAlert("dash-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    labelEl.textContent = origText;
  }
});

$("toggle-history-btn")?.addEventListener("click", () => {
  const isClosed = $("booking-history-panel")?.classList.contains("hidden");
  setBookingHistoryOpen(Boolean(isClosed));
});

$("refresh-runs-btn").addEventListener("click", () => refreshMe(false, { preserveRoute: true }));

// Hardened Account Deletion (Passphrase + SpaceBasic OTP Verification)
$("delete-account-trigger")?.addEventListener("click", () => {
  hideAlert("profile-alert");
  deleteAccountOtpSessionId = null;
  const isZeroPii = String(currentStudent?.login_identifier || "").startsWith("anon_");
  $("delete-ident-wrap")?.classList.toggle("hidden", !isZeroPii);
  if ($("delete-identifier")) $("delete-identifier").value = "";
  if ($("delete-passphrase")) $("delete-passphrase").value = "";
  if ($("delete-otp")) $("delete-otp").value = "";
  if ($("delete-otp-hint")) $("delete-otp-hint").textContent = "OTP will be sent to your enrolled SpaceBasic account.";
  $("delete-verify-box")?.classList.remove("hidden");
  $("delete-account-trigger")?.classList.add("hidden");
  (isZeroPii ? $("delete-identifier") : $("delete-passphrase"))?.focus();
});

$("delete-cancel-btn")?.addEventListener("click", () => {
  deleteAccountOtpSessionId = null;
  if (otpTimerInterval) {
    clearInterval(otpTimerInterval);
    otpTimerInterval = null;
  }
  if ($("delete-identifier")) $("delete-identifier").value = "";
  if ($("delete-passphrase")) $("delete-passphrase").value = "";
  if ($("delete-otp")) $("delete-otp").value = "";
  $("delete-verify-box")?.classList.add("hidden");
  $("delete-account-trigger")?.classList.remove("hidden");
});

$("delete-otp-send-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  const isZeroPii = String(currentStudent?.login_identifier || "").startsWith("anon_");
  const submittedIdent = $("delete-identifier")?.value.trim() || "";
  if (isZeroPii && !submittedIdent) {
    showAlert("profile-alert", "Enter your enrolled SpaceBasic email or mobile number.");
    $("delete-identifier")?.focus();
    return;
  }
  const btn = $("delete-otp-send-btn");
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = "Sending...";
  try {
    const res = await api("/api/me/delete/otp/start", {
      method: "POST",
      ...(submittedIdent ? { body: JSON.stringify({ identifier: submittedIdent }) } : {}),
    });
    deleteAccountOtpSessionId = res.otp_session_id;
    startOtpCountdown($("delete-otp-hint"), 600, null, () => {
      deleteAccountOtpSessionId = null;
    });
    showAlert("profile-alert", res.message || "SpaceBasic verification OTP sent.", "success");
    $("delete-otp")?.focus();
  } catch (err) {
    showAlert("profile-alert", err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

$("delete-account-btn")?.addEventListener("click", async () => {
  hideAlert("profile-alert");
  const dashboardPassphrase = $("delete-passphrase")?.value || "";
  const otpCode = $("delete-otp")?.value.trim() || "";
  if (!dashboardPassphrase) {
    showAlert("profile-alert", "Enter your current dashboard passphrase.");
    $("delete-passphrase")?.focus();
    return;
  }
  if (!deleteAccountOtpSessionId) {
    showAlert("profile-alert", "Click Send OTP first to verify your SpaceBasic account.");
    return;
  }
  if (!otpCode) {
    showAlert("profile-alert", "Enter the SpaceBasic OTP code.");
    $("delete-otp")?.focus();
    return;
  }
  const btn = $("delete-account-btn");
  btn.disabled = true;
  try {
    const submittedIdent = $("delete-identifier")?.value.trim() || "";
    const delRes = await api("/api/me", {
      method: "DELETE",
      body: JSON.stringify({
        dashboard_passphrase: dashboardPassphrase,
        otp_session_id: deleteAccountOtpSessionId,
        otp_code: otpCode,
        ...(submittedIdent ? { identifier: submittedIdent } : {}),
      }),
    });
    deleteAccountOtpSessionId = null;
    if (delRes?.stats) applyHealthMeta(delRes);
    renderLoggedOut("/");
    await refreshHealth({ force: true });
    showAlert("auth-alert", "Your account and linked sign-ins were disconnected and wiped.", "success");
  } catch (err) {
    showAlert("profile-alert", err.message || "Could not disconnect this account. Please try again.", "error");
  } finally {
    btn.disabled = false;
  }
});

function applyHealthMeta(data) {
  if (typeof data.enrollments_open === "boolean") {
    enrollmentsOpen = data.enrollments_open;
  }
  if (typeof data.enrollments_paused_message === "string" && data.enrollments_paused_message) {
    enrollmentsPausedMessage = data.enrollments_paused_message;
  }
  const total = Number(data.stats?.total_students ?? 0);
  if ($("enrolled-count-num")) {
    $("enrolled-count-num").textContent = String(total);
  }
  if ($("db-warning-banner")) {
    const showDbWarning = data.runtime === "vercel" && data.database_persistent === false;
    $("db-warning-banner").classList.toggle("hidden", !showDbWarning);
  }
}

let lastHealthCheckAt = 0;
const HEALTH_POLL_INTERVAL_MS = 60000;

async function refreshHealth({ force = false } = {}) {
  const onPublicLanding = currentRoute === "/" && !currentStudent;
  if (!force && !onPublicLanding) return;
  const now = Date.now();
  if (!force && now - lastHealthCheckAt < HEALTH_POLL_INTERVAL_MS) return;
  lastHealthCheckAt = now;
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
    setStoredInviteToken(null);
    renderDashboard(data, { animate: currentRoute !== "/dashboard" && currentRoute !== "/profile", preserveRoute });
  } catch (err) {
    if (err?.status === 401) {
      renderLoggedOut();
    }
  }
}

async function loadInitialState() {
  const rawPath = window.location.pathname;
  const bootRoute = routeFromPath(rawPath);
  const queryInvite = new URLSearchParams(window.location.search).get("invite") || "";
  const bootInvite = queryInvite || (bootRoute === "/connect" ? getStoredInviteToken() : "");
  if (bootRoute === "/dashboard" || bootRoute === "/profile") {
    playMealLoadingAnimation(0);
  }
  try {
    const data = await api("/api/bootstrap");
    applyHealthMeta(data);
    lastHealthCheckAt = Date.now();
    if (!(data.authenticated && data.student) && bootRoute === "/connect" && bootInvite && !enrollmentsOpen) {
      try {
        const invCheck = await api("/api/enrollment-invite/check", {
          method: "POST",
          body: JSON.stringify({ invite_token: bootInvite }),
        });
        if (invCheck?.valid) {
          setStoredInviteToken(bootInvite);
          if (queryInvite) {
            window.history.replaceState({ route: "/connect" }, "", "/connect");
          }
        } else {
          setStoredInviteToken(null);
          if (invCheck?.detail) {
            inviteRejectedMessage = invCheck.detail;
          }
        }
      } catch {
        setStoredInviteToken(null);
      }
    }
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
if (bootPath !== "/dashboard" && bootPath !== "/profile" && bootPath !== "/connect") {
  showView(bootPath, { push: false, animate: false });
}
loadInitialState();

window.addEventListener("focus", () => refreshHealth());
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") refreshHealth();
});
setInterval(() => {
  if (document.visibilityState === "visible") refreshHealth();
}, HEALTH_POLL_INTERVAL_MS);
