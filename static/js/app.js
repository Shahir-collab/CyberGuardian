/* CyberGuardian AI Web Frontend — Aligned with CyberGuardian UI Design SRS */

const RISK_META = {
  Low: {
    pillClass: "pill-low",
    segClass: "seg-low",
    segments: 1,
    headline: "Few warning signs found. Still verify.",
  },
  Medium: {
    pillClass: "pill-medium",
    segClass: "seg-medium",
    segments: 2,
    headline: "Be careful. Verify before acting.",
  },
  High: {
    pillClass: "pill-high",
    segClass: "seg-high",
    segments: 3,
    headline: "Likely a scam. Do not click or pay.",
  },
  Critical: {
    pillClass: "pill-critical",
    segClass: "seg-critical",
    segments: 4,
    headline: "Stop. Do not reply, pay or share.",
  },
};

const SAMPLES = {
  kyc: "Your bank account will be blocked within 24 hours. Complete your KYC verification immediately using http://sbi-kyc-update.xyz and share your OTP.",
  digital_arrest: "This is CBI Cyber Crime Officer. Your Aadhaar is linked to an illegal parcel. You are under digital arrest on Skype. Do not tell anyone and transfer Rs 95000 now to cancel your arrest warrant.",
  link: "http://hdfcbank-kyc-verify.top/login?next=http://evil.tk",
  official: "Reminder from Income Tax Department: File your ITR before the deadline only on https://incometax.gov.in/. Never share your OTP, password, or bank PIN.",
};

const PAY_QUESTIONS = [
  { key: "urgent_block_or_arrest_threat", text: "Did someone pressure you to hurry, or threaten block or arrest?" },
  { key: "receiving_money_via_qr_or_pin", text: "Were you told you will receive money, a refund, or a prize?" },
  { key: "unknown_caller_or_unverified", text: "Is this an unknown person or someone you have not verified independently?" },
  { key: "screen_sharing_active", text: "Did they ask you to share your screen (AnyDesk/TeamViewer) or install an app?" },
];

const state = {
  screen: "check",
  token: localStorage.getItem("cg_token") || null,
  user: null,
  lang: localStorage.getItem("cg_lang") || "en",
  simpleMode: localStorage.getItem("cg_simple") === "true",
  offlineMode: localStorage.getItem("cg_offline") === "true",
  onDeviceModel: null,
  authMode: "login", // login | register
  lastResult: null,
  lastScanUid: null,
  lastInputText: "",
  recentChecks: JSON.parse(localStorage.getItem("cg_recent_checks") || "[]"),
  guestCases: JSON.parse(localStorage.getItem("cg_guest_cases") || "[]"),
  emergencySteps: JSON.parse(localStorage.getItem("cg_emergency_steps") || "null"),
  emergencyResources: null,
  selectedBank: null,
  chatSessionId: null,
  knowledgeData: null,
  quizQuestions: [],
  quizIndex: 0,
  quizAnswers: {},
  quizFeedbackShown: false,
  payStep: 0, // 0=input, 1=qr_preview, 2..5=questions, 6=summary
  payData: {
    payee_upi: "",
    payee_phone: "",
    payee_domain_or_url: "",
    qr_payload: "",
    qrDecoded: null,
    urgent_block_or_arrest_threat: false,
    receiving_money_via_qr_or_pin: false,
    unknown_caller_or_unverified: false,
    screen_sharing_active: false,
  },
};

// --- Utilities ---
function esc(val) {
  if (val === null || val === undefined) return "";
  return String(val)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(msg) {
  const el = document.getElementById("toastEl");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function speakText(text) {
  if (!("speechSynthesis" in window)) {
    showToast("Read aloud is not supported in this browser.");
    return;
  }
  window.speechSynthesis.cancel();
  const utt = new SpeechSynthesisUtterance(text);
  const map = { en: "en-IN", hi: "hi-IN", ml: "ml-IN", ta: "ta-IN", kn: "kn-IN", te: "te-IN", bn: "bn-IN", mr: "mr-IN" };
  utt.lang = map[state.lang] || "en-IN";
  utt.rate = state.simpleMode ? 0.9 : 1.0;
  window.speechSynthesis.speak(utt);
}

function authHeaders(extra = {}) {
  const h = { ...extra };
  if (state.token) h["Authorization"] = `Bearer ${state.token}`;
  return h;
}

function friendlyHttpError(status, detail) {
  if (status === 401) return detail || "Email or password is incorrect.";
  if (status === 413) return "That file is too large to upload. Try a smaller screenshot.";
  if (status === 429) return "Too many requests right now. Please wait a moment and try again.";
  if (status === 400) return detail || "Please check what you entered and try again.";
  if (status >= 500) return "Something went wrong on the server. Try again in a moment.";
  return detail || "Request could not be completed.";
}

async function apiRequest(url, options = {}) {
  let resp;
  try {
    resp = await fetch(url, { ...options, headers: authHeaders(options.headers || {}) });
  } catch {
    const err = new Error("Can't reach the server. Try again.");
    err.isOffline = true;
    throw err;
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(friendlyHttpError(resp.status, data.detail));
  }
  return data;
}

function isLoneUrl(text) {
  const t = (text || "").trim();
  if (!t || /\s/.test(t)) return false;
  return /^(https?:\/\/)?[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(t);
}

// --- Navigation ---
const SCREEN_TITLES = {
  auth: "Sign in",
  check: "Check it before you act",
  result: "Check result",
  support: "Support",
  emergency: "Emergency help",
  pay: "Before you pay",
  cases: "Cases",
  learn: "Learn",
  settings: "Settings",
  tools: "WhatsApp & Tools",
};

function navigate(screenName) {
  state.screen = screenName;
  document.querySelectorAll(".screen").forEach((s) => s.classList.remove("active"));
  const el = document.getElementById(`screen-${screenName}`);
  if (el) el.classList.add("active");

  // Map sub-screens onto the closest nav tab highlight
  const navKey = screenName === "result" ? "check" : screenName;
  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-nav") === navKey);
  });

  document.getElementById("screenHeaderTitle").textContent = SCREEN_TITLES[screenName] || "CyberGuardian AI";
  // Header "Get help" pill is on every screen EXCEPT Emergency
  document.getElementById("headerGetHelpBtn").classList.toggle("hidden", screenName === "emergency");
  window.scrollTo({ top: 0, behavior: "instant" });

  if (screenName === "emergency") renderEmergencyScreen();
  if (screenName === "pay") renderPayWizard();
  if (screenName === "cases") loadCasesScreen();
  if (screenName === "learn") loadLearnScreen();
  if (screenName === "settings") renderSettingsScreen();
  if (screenName === "support") loadSupportHelplines();
}

// --- Bottom Sheet ---
let __lastFocused = null;
function openBottomSheet(title, htmlContent) {
  __lastFocused = document.activeElement;
  document.getElementById("sheetTitle").textContent = title;
  document.getElementById("sheetBody").innerHTML = htmlContent;
  const backdrop = document.getElementById("bottomSheet");
  backdrop.classList.add("open");
  const closeBtn = backdrop.querySelector("button");
  if (closeBtn) closeBtn.focus();
}
function closeBottomSheet() {
  document.getElementById("bottomSheet").classList.remove("open");
  if (__lastFocused && typeof __lastFocused.focus === "function") __lastFocused.focus();
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && document.getElementById("bottomSheet").classList.contains("open")) {
    closeBottomSheet();
  }
});

// --- 6.1 Login & Register ---
function shrinkHero(compact) {
  const hero = document.getElementById("loginHero");
  if (hero && window.innerWidth < 768) hero.classList.toggle("compact", compact);
}

function toggleAuthMode() {
  state.authMode = state.authMode === "login" ? "register" : "login";
  const isReg = state.authMode === "register";
  document.getElementById("fieldAuthUsername").style.display = isReg ? "block" : "none";
  document.getElementById("authEmailLabel").textContent = isReg ? "Email" : "Email or username";
  document.getElementById("authEmailInput").placeholder = isReg ? "you@example.com" : "you@example.com or username";
  document.getElementById("authSubmitBtn").textContent = isReg ? "Create account" : "Sign in";
  document.getElementById("authModeToggleBtn").textContent = isReg ? "Already have an account? Sign in" : "New here? Create an account";
  setFieldError("errAuthForm", "", null);
}

function togglePasswordEye() {
  const inp = document.getElementById("authPasswordInput");
  inp.type = inp.type === "password" ? "text" : "password";
}

function setFieldError(errId, msg, inputEl) {
  const errEl = document.getElementById(errId);
  if (!errEl) return;
  errEl.querySelector("span").textContent = msg;
  errEl.classList.toggle("visible", !!msg);
  if (inputEl) inputEl.classList.toggle("has-error", !!msg);
}

function validateAuthUsername() {
  if (state.authMode !== "register") return true;
  const inp = document.getElementById("authUsernameInput");
  const v = inp.value.trim();
  const ok = /^[a-zA-Z0-9_.-]{3,60}$/.test(v);
  setFieldError("errAuthUsername", ok ? "" : "Use 3–60 letters, numbers, dots, or underscores.", inp);
  return ok;
}

function validateAuthEmail() {
  const inp = document.getElementById("authEmailInput");
  const v = inp.value.trim();
  if (state.authMode === "login") {
    const ok = v.length >= 1;
    setFieldError("errAuthEmail", ok ? "" : "Enter your email or username.", inp);
    return ok;
  }
  const ok = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
  setFieldError("errAuthEmail", ok ? "" : "Enter a valid email address.", inp);
  return ok;
}

function validateAuthPassword() {
  const inp = document.getElementById("authPasswordInput");
  const ok = inp.value.length >= 8;
  setFieldError("errAuthPassword", ok ? "" : "Use at least 8 characters.", inp);
  return ok;
}

async function submitAuthForm() {
  if (!validateAuthUsername() || !validateAuthEmail() || !validateAuthPassword()) return;
  const btn = document.getElementById("authSubmitBtn");
  const prevText = btn.textContent;
  btn.disabled = true;
  btn.textContent = state.authMode === "register" ? "Creating..." : "Signing in...";
  setFieldError("errAuthForm", "", null);

  try {
    if (state.authMode === "register") {
      const res = await apiRequest("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("authUsernameInput").value.trim(),
          email: document.getElementById("authEmailInput").value.trim(),
          password: document.getElementById("authPasswordInput").value,
        }),
      });
      state.token = res.access_token;
      localStorage.setItem("cg_token", state.token);
      state.user = res.user;
      showToast("Account created");
    } else {
      const res = await apiRequest("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("authEmailInput").value.trim(),
          password: document.getElementById("authPasswordInput").value,
        }),
      });
      state.token = res.access_token;
      localStorage.setItem("cg_token", state.token);
      state.user = res.user;
      showToast("Signed in");
    }
    navigate("check");
  } catch (err) {
    setFieldError("errAuthForm", err.message, null);
  } finally {
    btn.disabled = false;
    btn.textContent = prevText;
  }
}

function continueAsGuest() {
  navigate("check");
}

// --- 6.2 Check (Home) ---
function onCheckInputChange() {
  const txt = document.getElementById("checkInput").value;
  document.getElementById("primaryCheckBtn").textContent = isLoneUrl(txt) ? "Check link" : "Check message";
  document.getElementById("checkErrorBox").style.display = "none";
}

async function pasteIntoCheckInput() {
  try {
    const clip = await navigator.clipboard.readText();
    if (clip) {
      document.getElementById("checkInput").value = clip;
      onCheckInputChange();
      showToast("Pasted from clipboard");
    }
  } catch {
    showToast("Paste manually using Ctrl+V or long-press.");
  }
}

function useSample(key) {
  document.getElementById("checkInput").value = SAMPLES[key] || "";
  onCheckInputChange();
}

function focusCheckInput() {
  const inp = document.getElementById("checkInput");
  inp.placeholder = "Paste a suspicious SMS, WhatsApp forward, job offer, or link...";
  inp.focus();
  inp.scrollIntoView({ behavior: "smooth", block: "center" });
}

function promptLinkFocus() {
  const inp = document.getElementById("checkInput");
  inp.placeholder = "Paste a website or payment link (e.g. https://...)";
  inp.focus();
  inp.scrollIntoView({ behavior: "smooth", block: "center" });
}

let __scanStepTimer = null;
function setCheckLoading(show, label = "Reading message...") {
  const skel = document.getElementById("checkSkeleton");
  skel.style.display = show ? "block" : "none";
  document.getElementById("checkLoadingStep").textContent = label;
  document.getElementById("primaryCheckBtn").disabled = show;

  clearInterval(__scanStepTimer);
  const pills = document.querySelectorAll("#scanProgressSteps .scan-step-pill");
  if (!show || !pills.length) return;
  let stepIdx = 0;
  const updatePills = () => {
    pills.forEach((p, idx) => {
      p.classList.toggle("active-step", idx === stepIdx);
      const badge = p.lastElementChild;
      if (badge) badge.innerHTML = idx < stepIdx ? "&#10003;" : idx === stepIdx ? "&#8987;" : "&bull;";
    });
  };
  updatePills();
  __scanStepTimer = setInterval(() => {
    stepIdx = Math.min(pills.length - 1, stepIdx + 1);
    updatePills();
  }, 420);
}

function showCheckError(msg) {
  const box = document.getElementById("checkErrorBox");
  box.style.display = "block";
  box.innerHTML = `
    <div class="notice-banner danger" style="margin-bottom:0;">
      <div style="flex:1;">
        <strong>Could not complete check</strong>
        <div class="t-caption" style="color:var(--danger-text);margin-top:2px;">${esc(msg)}</div>
      </div>
      <button class="btn btn-secondary btn-sm" onclick="runPrimaryCheck()">Try again</button>
    </div>`;
}

function saveRecentCheck(previewText, kind, riskLevel) {
  const snippet = (previewText || "").trim().slice(0, 90);
  if (!snippet) return;
  state.recentChecks = [
    { text: previewText, snippet, kind, riskLevel, at: new Date().toLocaleTimeString() },
    ...state.recentChecks.filter((x) => x.text !== previewText),
  ].slice(0, 6);
  localStorage.setItem("cg_recent_checks", JSON.stringify(state.recentChecks));
  renderRecentChecks();
}

function renderRecentChecks() {
  const countEl = document.getElementById("hubGaugeCount");
  if (countEl) {
    countEl.textContent = state.recentChecks.length
      ? `${state.recentChecks.length} recent check(s) on this device`
      : "No account needed • Local & AI";
  }
  const root = document.getElementById("recentChecksList");
  if (!state.recentChecks.length) {
    root.innerHTML = `<div class="t-caption">No recent checks saved on this device yet.</div>`;
    return;
  }
  root.innerHTML = state.recentChecks.map((r, i) => `
    <button type="button" class="checklist-row" style="width:100%;text-align:left;cursor:pointer;" onclick="reopenRecent(${i})">
      <div style="flex:1;min-width:0;">
        <div style="font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(r.snippet)}</div>
        <div class="t-caption">${esc(r.kind)} • ${esc(r.riskLevel)} • ${esc(r.at)}</div>
      </div>
    </button>`).join("");
}

function reopenRecent(idx) {
  const item = state.recentChecks[idx];
  if (!item) return;
  document.getElementById("checkInput").value = item.text;
  onCheckInputChange();
}

function clearRecentChecks() {
  state.recentChecks = [];
  localStorage.removeItem("cg_recent_checks");
  renderRecentChecks();
  showToast("Recent checks cleared");
}

// AF-10 Offline model inference
async function ensureOnDeviceModel() {
  if (state.onDeviceModel) return state.onDeviceModel;
  const resp = await fetch("/static/models/on_device_model.json");
  state.onDeviceModel = await resp.json();
  return state.onDeviceModel;
}

function runOnDeviceTextModel(text, model) {
  const cleaned = (text || "").toLowerCase().replace(/[^\p{L}\p{N}\s]/gu, " ").trim();
  const words = cleaned.split(/\s+/).filter(Boolean);
  const tf = new Map();
  for (let i = 0; i < words.length; i++) {
    tf.set(words[i], (tf.get(words[i]) || 0) + 1);
    if (i + 1 < words.length) tf.set(`${words[i]} ${words[i + 1]}`, (tf.get(`${words[i]} ${words[i + 1]}`) || 0) + 1);
  }
  const vec = [];
  let normSq = 0;
  for (const [term, count] of tf.entries()) {
    const idx = model.vocabulary[term];
    if (idx !== undefined) {
      const v = (1 + Math.log(count)) * model.idf[idx];
      vec.push([idx, v]);
      normSq += v * v;
    }
  }
  const norm = Math.sqrt(normSq) || 1;
  let logit = model.intercept;
  for (const [idx, v] of vec) logit += (v / norm) * model.weights[idx];
  const prob = 1 / (1 + Math.exp(-Math.max(-30, Math.min(30, logit))));
  const risk_level = prob >= 0.8 ? "Critical" : prob >= 0.55 ? "High" : prob >= 0.35 ? "Medium" : "Low";
  return {
    crisis_triggered: false,
    risk_level,
    is_scam: prob >= model.threshold,
    categories: prob >= model.threshold ? ["general_scam"] : [],
    highlighted_phrases: [],
    explanation: "Checked offline on your device without sending text to a server.",
    recommended_actions: prob >= model.threshold
      ? ["Do not click links or share OTPs or UPI PINs.", "Verify through an official app or number."]
      : ["Still verify independently before paying or sharing personal details."],
    needs_human_review: prob >= 0.4 && prob <= 0.65,
    screen_share_or_apk_warning: /(anydesk|teamviewer|quicksupport|\.apk)/i.test(text),
  };
}

async function runPrimaryCheck() {
  const raw = document.getElementById("checkInput").value.trim();
  if (!raw) {
    showCheckError("Paste a message or link first.");
    return;
  }
  document.getElementById("checkErrorBox").style.display = "none";

  const isUrl = isLoneUrl(raw);
  setCheckLoading(true, isUrl ? "Inspecting link..." : "Reading message...");

  try {
    if (state.offlineMode && !isUrl) {
      const model = await ensureOnDeviceModel();
      const localRes = runOnDeviceTextModel(raw, model);
      presentResult(raw, localRes, null, "text");
      return;
    }
    if (isUrl) {
      const res = await apiRequest("/api/analyze/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: raw }),
      });
      presentResult(raw, res.analysis, res.scan_uid, "url");
    } else {
      const res = await apiRequest("/api/analyze/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: raw, language_hint: state.lang }),
      });
      presentResult(raw, res.analysis, res.scan_uid, "text");
    }
  } catch (err) {
    showCheckError(err.message);
  } finally {
    setCheckLoading(false);
  }
}

async function handleScreenshotPicked(event) {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;

  const reader = new FileReader();
  reader.onload = (e) => {
    document.getElementById("ocrImagePreview").innerHTML =
      `<img src="${esc(e.target.result)}" alt="Uploaded screenshot preview" style="max-width:100%;max-height:220px;border-radius:12px;border:1px solid var(--border);">`;
  };
  reader.readAsDataURL(file);

  setCheckLoading(true, "Reading text from screenshot...");
  try {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("language", state.lang);
    fd.append("auto_analyze", "false");
    const res = await apiRequest("/api/analyze/ocr", { method: "POST", body: fd });
    document.getElementById("ocrEditCard").style.display = "block";
    document.getElementById("ocrReviewInput").value = res.ocr.extracted_text || "";
    document.getElementById("ocrEngineNote").textContent =
      `Text extracted (${res.ocr.line_count} lines). Review or edit before checking.`;
    if (res.qr_analyses && res.qr_analyses.length) {
      showToast("QR code also found in screenshot");
    }
  } catch (err) {
    showCheckError(err.message);
  } finally {
    setCheckLoading(false);
  }
}

async function runReviewedOcrCheck() {
  const text = document.getElementById("ocrReviewInput").value.trim();
  if (!text) return showToast("Enter or review text first.");
  setCheckLoading(true, "Checking extracted text...");
  try {
    const res = await apiRequest("/api/analyze/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, source_type: "screenshot_ocr", language_hint: state.lang }),
    });
    presentResult(text, res.analysis, res.scan_uid, "screenshot");
  } catch (err) {
    showCheckError(err.message);
  } finally {
    setCheckLoading(false);
  }
}

function openQrPickerSheet() {
  openBottomSheet("Scan a QR code", `
    <p class="t-body" style="margin-top:0;">Upload a QR image or paste the QR text/UPI link. CyberGuardian checks who it pays without opening a payment app.</p>
    <button class="btn btn-primary btn-full" onclick="closeBottomSheet(); document.getElementById('qrImagePicker').click();">Choose QR image</button>
    <div style="height:12px;"></div>
    <div class="field">
      <label for="sheetQrPayload">Or paste QR text / UPI link</label>
      <input id="sheetQrPayload" class="input" type="text" placeholder="upi://pay?pa=name@bank&pn=Name&am=500">
    </div>
    <button class="btn btn-secondary btn-full" onclick="submitQrPayloadFromSheet()">Check QR text</button>
  `);
}

async function handleQrImagePicked(event) {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  setCheckLoading(true, "Decoding QR code...");
  try {
    const fd = new FormData();
    fd.append("file", file);
    const res = await apiRequest("/api/analyze/qr", { method: "POST", body: fd });
    if (!res.qr_found) {
      showCheckError(res.message || "No readable QR code found in image.");
      return;
    }
    presentResult(res.results[0].payload, res.results[0], res.scan_uid, "qr");
  } catch (err) {
    showCheckError(err.message);
  } finally {
    setCheckLoading(false);
  }
}

async function submitQrPayloadFromSheet() {
  const qr_payload = document.getElementById("sheetQrPayload").value.trim();
  if (!qr_payload) return;
  closeBottomSheet();
  setCheckLoading(true, "Checking QR code...");
  try {
    const res = await apiRequest("/api/analyze/qr-payload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ qr_payload }),
    });
    presentResult(qr_payload, res.analysis, res.scan_uid, "qr");
  } catch (err) {
    showCheckError(err.message);
  } finally {
    setCheckLoading(false);
  }
}

// --- 6.3 Result Screen ("Show me why") & 6.5 Crisis Support Replacement ---
function presentResult(inputText, analysis, scanUid, kind) {
  // Section 6.5: Self-harm / immediate danger replaces Result entirely!
  if (analysis.crisis_triggered) {
    renderCrisisSupport(analysis.crisis_details);
    navigate("support");
    return;
  }

  state.lastResult = analysis;
  state.lastScanUid = scanUid;
  state.lastInputText = inputText;

  const riskLevel = analysis.risk_level || "Low";
  saveRecentCheck(inputText, kind, riskLevel);

  const meta = RISK_META[riskLevel] || RISK_META.Low;
  const highlights = analysis.highlighted_phrases || [];
  const cats = analysis.categories || [];
  const steps = (analysis.recommended_actions || []).slice(0, 3);
  const isHighOrCritical = riskLevel === "High" || riskLevel === "Critical";

  // Build numbered clickable EvidenceText (merging overlapping spans)
  const sortedSpans = [...highlights]
    .filter((h) => Number.isInteger(h.start) && Number.isInteger(h.end) && h.end > h.start && h.end <= inputText.length)
    .sort((a, b) => a.start - b.start);

  const mergedSpans = [];
  for (const sp of sortedSpans) {
    if (!mergedSpans.length || sp.start >= mergedSpans[mergedSpans.length - 1].end) {
      mergedSpans.push({ ...sp });
    }
  }

  let evidenceHtml = "";
  let cursor = 0;
  mergedSpans.forEach((sp, idx) => {
    const num = idx + 1;
    evidenceHtml += esc(inputText.slice(cursor, sp.start));
    const sevCls = isHighOrCritical ? "ev-mark ev-critical" : "ev-mark";
    evidenceHtml += `<button type="button" class="${sevCls}" onclick="openHighlightReason(${idx})" aria-label="Warning phrase ${num}: ${esc(sp.reason)}">${esc(inputText.slice(sp.start, sp.end))}<span class="ev-num">${num}</span></button>`;
    cursor = sp.end;
  });
  evidenceHtml += esc(inputText.slice(cursor));
  state.__currentEvidenceSpans = mergedSpans;

  // Plain-text list of highlight reasons below (Section 8 accessibility)
  const reasonsList = mergedSpans.length
    ? mergedSpans.map((sp, i) => `<li><strong>(${i + 1}) "${esc(sp.phrase)}"</strong> — ${esc(sp.reason)}</li>`).join("")
    : (analysis.indicators || []).map((ind) => `<li>${esc(String(ind).replace(/_/g, " "))}</li>`).join("");

  const qrBanner = kind === "qr" && analysis.payment_warning
    ? `<div class="notice-banner warn"><strong>${esc(analysis.payment_warning)}</strong></div>`
    : "";
  const apkBanner = analysis.screen_share_or_apk_warning
    ? `<div class="notice-banner danger"><strong>Screen-sharing or unknown APK request detected. Do not install unknown apps or share your screen.</strong></div>`
    : "";

  const orbClass = `orb-${riskLevel.toLowerCase()}`;
  const leftCol = `
    <div>
      <div class="risk-banner">
        <div class="result-orb ${orbClass}" aria-hidden="true">
          <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>
        </div>
        <div class="risk-meter-bars" role="img" aria-label="Risk level ${esc(riskLevel)}">
          ${[1, 2, 3, 4].map((i) => `<div class="risk-seg ${i <= meta.segments ? meta.segClass : ""}"></div>`).join("")}
        </div>
        <div class="risk-level-row" style="justify-content:center;">
          <span class="risk-pill ${meta.pillClass}">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span>${esc(riskLevel)} risk</span>
          </span>
          ${analysis.needs_human_review ? `<span class="t-caption">We're not sure about this one.</span>` : ""}
        </div>
        <h2 class="t-title" id="resultHeading" style="margin-bottom:4px;">${esc(meta.headline)}</h2>
        ${cats.length ? `<div class="chips-wrap" style="justify-content:center;margin-top:10px;margin-bottom:0;">${cats.map((c) => `<span class="chip">${esc(c.replace(/_/g, " "))}</span>`).join("")}</div>` : ""}
      </div>

      ${qrBanner}
      ${apkBanner}

      <div class="card">
        <div class="row-gap" style="justify-content:space-between;margin-bottom:10px;">
          <strong>Why this was flagged</strong>
          ${state.simpleMode ? `<button type="button" class="btn btn-secondary btn-sm" onclick="readCurrentResult()">Read aloud</button>` : ""}
        </div>
        <div class="evidence-box">${evidenceHtml || esc(inputText)}</div>
        ${reasonsList ? `<ul class="t-caption" style="margin:12px 0 0 18px;padding:0;">${reasonsList}</ul>` : `<p class="t-caption" style="margin-bottom:0;">${esc(analysis.explanation)}</p>`}
      </div>
    </div>`;

  const primaryActionHtml = isHighOrCritical
    ? `<button class="btn btn-danger btn-full" onclick="navigate('emergency')">I've already paid or shared</button>`
    : `<button class="btn btn-primary btn-full" onclick="navigate('check')">Check another</button>`;

  const rightCol = `
    <div>
      <div class="card">
        <h3 class="t-title">What to do now</h3>
        <ol style="margin:0 0 16px 20px;padding:0;">
          ${(steps.length ? steps : ["Verify independently through an official website or app before taking action."]).map((s) => `<li style="margin-bottom:8px;">${esc(s)}</li>`).join("")}
        </ol>
        ${primaryActionHtml}
        <div class="row-gap" style="justify-content:space-between;margin-top:12px;">
          <button type="button" class="btn btn-text btn-sm" onclick="saveResultAsCase()">Save to case</button>
          <button type="button" class="btn btn-text btn-sm" onclick="navigate('emergency')">Report</button>
          <button type="button" class="btn btn-text btn-sm" onclick="openResultWrongSheet()">Result is wrong</button>
        </div>
      </div>
      <p class="t-caption" style="text-align:center;">Automated checks can miss scams.</p>
    </div>`;

  document.getElementById("resultContentRoot").innerHTML = `<div class="result-two-col">${leftCol}${rightCol}</div>`;
  navigate("result");
}

function readCurrentResult() {
  if (!state.lastResult) return;
  const meta = RISK_META[state.lastResult.risk_level] || RISK_META.Low;
  const steps = (state.lastResult.recommended_actions || []).slice(0, 3).join(". ");
  speakText(`${state.lastResult.risk_level} risk. ${meta.headline}. ${steps}`);
}

function openHighlightReason(idx) {
  const sp = (state.__currentEvidenceSpans || [])[idx];
  if (!sp) return;
  openBottomSheet(`Signal #${idx + 1}`, `
    <div class="card-hi">
      <div class="t-caption">Highlighted phrase</div>
      <div style="font-weight:700;margin-top:4px;">"${esc(sp.phrase)}"</div>
    </div>
    <p class="t-body">${esc(sp.reason)}</p>
    <p class="t-caption">Category: ${esc(String(sp.category || "general").replace(/_/g, " "))}</p>
  `);
}

function openResultWrongSheet() {
  openBottomSheet("Result is wrong", `
    <p class="t-body" style="margin-top:0;">Tell reviewers what this message actually is. Feedback goes to human review only.</p>
    <div class="field">
      <label for="fbExpectedSelect">Expected label</label>
      <select id="fbExpectedSelect" class="input">
        <option value="legitimate">Legitimate message / link</option>
        <option value="upi_fraud">UPI or QR scam</option>
        <option value="phishing">Phishing link</option>
        <option value="police_impersonation">Police / digital arrest impersonation</option>
        <option value="sextortion">Blackmail / sextortion</option>
        <option value="job_fraud">Fake job offer</option>
      </select>
    </div>
    <div class="field">
      <label for="fbCommentInput">Short note (optional)</label>
      <input id="fbCommentInput" class="input" type="text" placeholder="Why was the result wrong?">
    </div>
    <button class="btn btn-primary btn-full" onclick="submitResultWrong()">Send for review</button>
  `);
}

async function submitResultWrong() {
  try {
    await apiRequest("/api/feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scan_uid: state.lastScanUid,
        predicted_label: state.lastResult?.primary_category || "unknown",
        expected_label: document.getElementById("fbExpectedSelect").value,
        comment: document.getElementById("fbCommentInput").value.trim(),
        consent_for_training: false,
      }),
    });
    closeBottomSheet();
    showToast("Sent for human review");
  } catch (err) {
    showToast(err.message);
  }
}

// --- 6.5 Crisis Support Screen ---
function renderCrisisSupport(details) {
  const box = document.getElementById("crisisSupportBox");
  box.style.display = "block";
  const helplines = (details && details.helplines) || [
    { name: "Tele-MANAS Mental Health Helpline", number: "14416", availability: "24x7" },
    { name: "Kiran Mental Health Helpline", number: "1800-599-0019", availability: "24x7" },
    { name: "Women Helpline", number: "181", availability: "24x7" },
  ];
  document.getElementById("crisisHelplinesList").innerHTML = helplines.map((h) => `
    <div class="checklist-row" style="justify-content:space-between;align-items:center;">
      <div>
        <strong>${esc(h.name)}</strong>
        <div class="t-caption">${esc(h.number)} • ${esc(h.availability || "24x7")}</div>
      </div>
      <a class="btn btn-secondary btn-sm" href="tel:${esc(h.number)}">Call</a>
    </div>`).join("");
}

function openTrustedShareSheet() {
  const sampleText = "I am going through a difficult situation right now and could really use your support. Can we talk?";
  openBottomSheet("Message someone you trust", `
    <p class="t-body" style="margin-top:0;">Nothing is sent automatically. Copy or open your messaging app to reach someone you trust.</p>
    <div class="field">
      <label for="trustedMsgText">Message to send</label>
      <textarea id="trustedMsgText" class="input" rows="3">${esc(sampleText)}</textarea>
    </div>
    <div class="grid-2">
      <button class="btn btn-primary" onclick="navigator.clipboard.writeText(document.getElementById('trustedMsgText').value); showToast('Message copied');">Copy message</button>
      <a class="btn btn-secondary" id="trustedSmsLink" href="sms:?body=${encodeURIComponent(sampleText)}">Open SMS app</a>
    </div>
  `);
}

async function loadSupportHelplines() {
  try {
    const res = await apiRequest("/api/emergency/resources");
    state.emergencyResources = res;
    document.getElementById("supportVerifiedHelplines").innerHTML = res.helplines.slice(0, 4).map((h) => `
      <div class="checklist-row" style="justify-content:space-between;align-items:center;">
        <div><strong>${esc(h.name)}</strong><div class="t-caption">${esc(h.number)} • ${esc(h.availability)}</div></div>
        <a class="btn btn-secondary btn-sm" href="tel:${esc(h.number)}">Call</a>
      </div>`).join("");
  } catch {
    // Bundled fallback numbers
  }
}

async function sendSupportMessage() {
  const inp = document.getElementById("supportChatInput");
  const msg = inp.value.trim();
  if (!msg) return;
  inp.value = "";
  const stream = document.getElementById("supportChatStream");
  stream.innerHTML += `<div class="bubble bubble-user">${esc(msg)}</div>`;
  try {
    const res = await apiRequest("/api/chat/support", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: msg, session_id: state.chatSessionId }),
    });
    state.chatSessionId = res.session_id;
    const b = res.bot_response;
    if (b.is_crisis) renderCrisisSupport(b.crisis_details);
    stream.innerHTML += `
      <div class="bubble bubble-bot">
        <div>${esc(b.reply)}</div>
        <ul class="t-caption" style="margin:6px 0 0 18px;">${(b.immediate_actions || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
      </div>`;
    stream.scrollTop = stream.scrollHeight;
  } catch (err) {
    stream.innerHTML += `<div class="bubble bubble-bot" style="color:var(--danger-text);">${esc(err.message)}</div>`;
  }
}

// --- 6.4 Emergency Screen ---
function getDefaultEmergencyChecklist() {
  return [
    { id: "call_1930", label: "Call 1930", detail: "National Cyber Financial Fraud Helpline (24x7)", actionLabel: "Call", href: "tel:1930", checked: false, timestamp: null },
    { id: "call_bank", label: "Call your bank", detail: "Block compromised UPI, card, or netbanking", actionLabel: "Choose bank", onclick: "openChooseBankSheet()", checked: false, timestamp: null },
    { id: "save_ev", label: "Save evidence", detail: "Screenshots, UTR transaction ID, caller number", actionLabel: "Add", onclick: "navigate('cases')", checked: false, timestamp: null },
    { id: "file_portal", label: "File at cybercrime.gov.in", detail: "Official National Cyber Crime Reporting Portal", actionLabel: "Open", href: "https://cybercrime.gov.in/", checked: false, timestamp: null },
  ];
}

async function renderEmergencyScreen() {
  if (!state.emergencySteps) {
    state.emergencySteps = getDefaultEmergencyChecklist();
    localStorage.setItem("cg_emergency_steps", JSON.stringify(state.emergencySteps));
  }
  if (!state.emergencyResources) {
    try { state.emergencyResources = await apiRequest("/api/emergency/resources"); } catch { /* offline bundled */ }
  }
  const root = document.getElementById("emergencyChecklistRoot");
  root.innerHTML = state.emergencySteps.map((s, idx) => `
    <div class="checklist-row">
      <button type="button" class="check-box-btn ${s.checked ? "checked" : ""}" onclick="toggleEmergencyCheck(${idx})" aria-label="Mark ${esc(s.label)} done">
        ${s.checked ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>` : ""}
      </button>
      <div style="flex:1;">
        <strong>${esc(s.label)}</strong>
        <div class="t-caption">${esc(s.detail)}</div>
        ${s.timestamp ? `<div class="t-caption" style="color:var(--risk-low);">Done at ${esc(s.timestamp)}</div>` : ""}
      </div>
      ${s.href
        ? `<a class="btn btn-secondary btn-sm" href="${esc(s.href)}" ${s.href.startsWith("http") ? 'target="_blank" rel="noopener noreferrer"' : ""}>${esc(s.actionLabel)}</a>`
        : `<button type="button" class="btn btn-secondary btn-sm" onclick="${s.onclick}">${esc(s.actionLabel)}</button>`}
    </div>`).join("");
}

function toggleEmergencyCheck(idx) {
  const step = state.emergencySteps[idx];
  step.checked = !step.checked;
  step.timestamp = step.checked ? new Date().toLocaleTimeString() : null;
  localStorage.setItem("cg_emergency_steps", JSON.stringify(state.emergencySteps));
  renderEmergencyScreen();
}

function openChooseBankSheet() {
  const banks = (state.emergencyResources && state.emergencyResources.banks_and_psps) || [
    { code: "sbi", name: "State Bank of India (SBI)", toll_free: ["1800-1234", "1800-2100"] },
    { code: "hdfc", name: "HDFC Bank", toll_free: ["1800-1600", "1800-2600"] },
    { code: "icici", name: "ICICI Bank", toll_free: ["1800-1080"] },
    { code: "axis", name: "Axis Bank", toll_free: ["1800-103-5577"] },
  ];
  openBottomSheet("Choose bank or payment app", `
    <p class="t-caption" style="margin-top:0;">Last checked: 2026-12-01. If your bank is not listed, use the number on the back of your card.</p>
    ${banks.map((b) => `
      <div class="checklist-row" style="justify-content:space-between;align-items:center;">
        <div>
          <strong>${esc(b.name)}</strong>
          <div class="t-caption">${esc(b.toll_free.join(" / "))}</div>
        </div>
        <a class="btn btn-primary btn-sm" href="tel:${esc(b.toll_free[0])}" onclick="selectEmergencyBank('${esc(b.name)}', '${esc(b.toll_free[0])}')">Call</a>
      </div>`).join("")}
  `);
}

function selectEmergencyBank(name, num) {
  document.getElementById("verifiedBankSummary").textContent = `${name}: ${num} (Last checked: 2026-12-01)`;
  closeBottomSheet();
}

function copyEmergencyTimeline() {
  const lines = (state.emergencySteps || []).map((s) => `[${s.checked ? "DONE " + s.timestamp : "TODO"}] ${s.label}`);
  navigator.clipboard.writeText(`CyberGuardian Emergency Timeline:\n${lines.join("\n")}`);
  showToast("Timeline copied");
}

// --- 6.6 Before You Pay Wizard ---
function renderPayWizard() {
  const root = document.getElementById("payWizardCard");
  const s = state.payStep;
  const d = state.payData;

  if (s === 0) {
    root.innerHTML = `
      <h3 class="t-title">Step 1: Check payee details</h3>
      <p class="t-caption" style="margin-top:0;">Upload a payment QR image or enter a UPI ID, link, or phone number. CyberGuardian never opens a payment app.</p>
      <input type="file" id="payQrPicker" accept="image/*" style="display:none;" onchange="handlePayQrPicked(event)">
      <button class="btn btn-secondary btn-full" onclick="document.getElementById('payQrPicker').click()">Upload QR image</button>
      <div style="height:12px;"></div>
      <div class="field"><label for="wizUpiInput">Or paste UPI ID / QR text</label><input id="wizUpiInput" class="input" type="text" value="${esc(d.qr_payload || d.payee_upi)}" placeholder="name@okaxis or upi://pay?..."></div>
      <div class="field"><label for="wizLinkInput">Website or payment link (optional)</label><input id="wizLinkInput" class="input" type="text" value="${esc(d.payee_domain_or_url)}" placeholder="https://..."></div>
      <button class="btn btn-primary btn-full" onclick="advancePayStepFromInput()">Continue</button>`;
  } else if (s === 1) {
    const q = d.qrDecoded;
    const p = q && q.payee_details;
    root.innerHTML = `
      <h3 class="t-title">Read from the code, not verified</h3>
      <div class="card-hi">
        <div><strong>Payee Name (pn):</strong> ${esc(p ? p.payee_name : "Not provided")}</div>
        <div><strong>UPI ID (pa):</strong> ${esc(p ? p.vpa : (d.payee_upi || "Not provided"))}</div>
        <div><strong>Amount (am):</strong> ${esc(p ? p.amount : "User-entered")}</div>
      </div>
      <p class="t-caption">These fields come directly from the QR or text you provided and are not verified by your bank.</p>
      <div class="grid-2">
        <button class="btn btn-secondary" onclick="state.payStep=0; renderPayWizard();">Back</button>
        <button class="btn btn-primary" onclick="state.payStep=2; renderPayWizard();">Next questions</button>
      </div>`;
  } else if (s >= 2 && s <= 5) {
    const qIdx = s - 2;
    const qObj = PAY_QUESTIONS[qIdx];
    root.innerHTML = `
      <div class="t-caption" style="margin-bottom:6px;">Question ${qIdx + 1} of ${PAY_QUESTIONS.length}</div>
      <h3 class="t-title">${esc(qObj.text)}</h3>
      <div class="grid-2" style="margin-top:16px;">
        <button class="btn btn-danger-outline" onclick="answerPayQuestion('${esc(qObj.key)}', true)">Yes</button>
        <button class="btn btn-secondary" onclick="answerPayQuestion('${esc(qObj.key)}', false)">No</button>
      </div>
      <button class="btn btn-text btn-sm" style="margin-top:12px;" onclick="state.payStep--; renderPayWizard();">Back</button>`;
  } else if (s === 6) {
    const res = state.__paySummary;
    const meta = RISK_META[res.risk_level] || RISK_META.Low;
    root.innerHTML = `
      <div class="risk-meter-bars">
        ${[1, 2, 3, 4].map((i) => `<div class="risk-seg ${i <= meta.segments ? meta.segClass : ""}"></div>`).join("")}
      </div>
      <span class="risk-pill ${meta.pillClass}">${esc(res.risk_level)} risk</span>
      <h3 class="t-title" style="margin-top:8px;">${esc(res.verdict.replace(/_/g, " "))}</h3>
      <ul style="margin:8px 0 16px 20px;">${res.warnings.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
      <div class="grid-2">
        <button class="btn btn-secondary" onclick="resetPayWizard()">Check another</button>
        <button class="btn btn-danger" onclick="navigate('emergency')">Get help</button>
      </div>`;
  }
}

async function handlePayQrPicked(event) {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  try {
    const fd = new FormData();
    fd.append("file", file);
    const res = await apiRequest("/api/analyze/qr", { method: "POST", body: fd });
    if (!res.qr_found) return showToast("No QR code found in image.");
    state.payData.qrDecoded = res.results[0];
    state.payData.qr_payload = res.results[0].payload;
    state.payData.payee_upi = res.results[0].payee_details?.vpa || "";
    state.payStep = 1;
    renderPayWizard();
  } catch (err) {
    showToast(err.message);
  }
}

async function advancePayStepFromInput() {
  const raw = document.getElementById("wizUpiInput").value.trim();
  const link = document.getElementById("wizLinkInput").value.trim();
  state.payData.payee_domain_or_url = link;
  if (raw.toLowerCase().startsWith("upi://")) {
    state.payData.qr_payload = raw;
    try {
      const r = await apiRequest("/api/analyze/qr-payload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ qr_payload: raw }),
      });
      state.payData.qrDecoded = r.analysis;
      state.payData.payee_upi = r.analysis.payee_details?.vpa || "";
    } catch { /* ignore */ }
  } else {
    state.payData.payee_upi = raw;
    state.payData.qr_payload = "";
    state.payData.qrDecoded = null;
  }
  state.payStep = 1;
  renderPayWizard();
}

async function answerPayQuestion(key, val) {
  state.payData[key] = val;
  if (state.payStep < 5) {
    state.payStep++;
    renderPayWizard();
    return;
  }
  try {
    const res = await apiRequest("/api/payments/check-before-you-pay", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        payee_upi: state.payData.payee_upi || null,
        payee_domain_or_url: state.payData.payee_domain_or_url || null,
        qr_payload: state.payData.qr_payload || null,
        receiving_money_via_qr_or_pin: state.payData.receiving_money_via_qr_or_pin,
        urgent_block_or_arrest_threat: state.payData.urgent_block_or_arrest_threat,
        unknown_caller_or_unverified: state.payData.unknown_caller_or_unverified,
        screen_sharing_active: state.payData.screen_sharing_active,
      }),
    });
    state.__paySummary = res;
    state.payStep = 6;
    renderPayWizard();
  } catch (err) {
    showToast(err.message);
  }
}

function resetPayWizard() {
  state.payStep = 0;
  state.payData = {
    payee_upi: "", payee_phone: "", payee_domain_or_url: "", qr_payload: "", qrDecoded: null,
    urgent_block_or_arrest_threat: false, receiving_money_via_qr_or_pin: false,
    unknown_caller_or_unverified: false, screen_sharing_active: false,
  };
  renderPayWizard();
}

// --- 6.7 Cases Screen ---
async function loadCasesScreen() {
  document.getElementById("caseDetailRoot").style.display = "none";
  document.getElementById("casesListRoot").style.display = "block";
  const guestBanner = document.getElementById("guestCasesBanner");

  let items = [];
  if (state.token) {
    guestBanner.style.display = "none";
    try {
      const res = await apiRequest("/api/cases");
      items = res.items.map((c) => ({ ...c, source: "server" }));
    } catch {
      items = state.guestCases.map((c) => ({ ...c, source: "device" }));
    }
  } else {
    guestBanner.style.display = "flex";
    items = state.guestCases.map((c) => ({ ...c, source: "device" }));
  }

  const root = document.getElementById("casesListRoot");
  if (!items.length) {
    root.innerHTML = `
      <div class="card">
        <h3 class="t-title">No cases saved yet</h3>
        <p class="t-caption">Save suspicious messages, transaction IDs, and consented evidence here.</p>
        <button class="btn btn-primary" onclick="openNewCaseSheet()">Create first case</button>
      </div>`;
    return;
  }
  root.innerHTML = items.map((c) => `
    <div class="card">
      <div class="row-gap" style="justify-content:space-between;">
        <div>
          <strong>${esc(c.title)}</strong>
          <div class="t-caption">${esc((c.created_at || "").slice(0, 10))} • Saved by you</div>
        </div>
        <button class="btn btn-secondary btn-sm" onclick="openCaseDetail('${esc(c.case_id)}', '${esc(c.source)}')">Open</button>
      </div>
    </div>`).join("");
}

function saveResultAsCase() {
  const title = `Flagged ${state.lastResult?.primary_category || "message"}`.replace(/_/g, " ");
  openNewCaseSheet(title, state.lastInputText);
}

function openNewCaseSheet(prefillTitle = "", prefillDesc = "") {
  openBottomSheet("New case", `
    <div class="field"><label for="newCaseTitle">Title</label><input id="newCaseTitle" class="input" type="text" value="${esc(prefillTitle)}" placeholder="e.g. Fake KYC UPI message"></div>
    <div class="field"><label for="newCaseCat">Category</label><input id="newCaseCat" class="input" type="text" value="upi_fraud"></div>
    <div class="field"><label for="newCaseDesc">Description</label><textarea id="newCaseDesc" class="input" rows="3" placeholder="What happened?">${esc(prefillDesc)}</textarea></div>
    <button class="btn btn-primary btn-full" onclick="createCaseSubmit()">Save case</button>
  `);
}

async function createCaseSubmit() {
  const title = document.getElementById("newCaseTitle").value.trim();
  const category = document.getElementById("newCaseCat").value.trim() || "general_scam";
  const description = document.getElementById("newCaseDesc").value.trim();
  if (title.length < 3 || description.length < 5) return showToast("Enter a title and short description.");

  if (state.token) {
    try {
      await apiRequest("/api/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ category, title, description }),
      });
      closeBottomSheet();
      showToast("Case saved");
      navigate("cases");
      return;
    } catch (err) {
      return showToast(err.message);
    }
  }
  state.guestCases.unshift({
    case_id: "LOCAL-" + Date.now(),
    title,
    category,
    description,
    created_at: new Date().toISOString(),
    evidence: [],
    action_log: [{ timestamp: new Date().toISOString(), action: "Saved by you on this device" }],
  });
  localStorage.setItem("cg_guest_cases", JSON.stringify(state.guestCases));
  closeBottomSheet();
  showToast("Case saved");
  navigate("cases");
}

async function openCaseDetail(caseId, source) {
  let c;
  if (source === "server" && state.token) {
    c = await apiRequest(`/api/cases/${encodeURIComponent(caseId)}`);
  } else {
    c = state.guestCases.find((x) => x.case_id === caseId);
  }
  if (!c) return;
  state.__activeCase = c;
  state.__activeCaseSource = source;
  document.getElementById("casesListRoot").style.display = "none";
  const detail = document.getElementById("caseDetailRoot");
  detail.style.display = "block";
  detail.innerHTML = `
    <button class="btn btn-text btn-sm" onclick="loadCasesScreen()" style="margin-bottom:8px;">&larr; All cases</button>
    <div class="card">
      <h3 class="t-title">${esc(c.title)}</h3>
      <div class="t-caption">Status: Saved by you • ${esc(c.case_id)}</div>
      <p class="t-body">${esc(c.description)}</p>
      <div class="row-gap">
        <button class="btn btn-secondary btn-sm" onclick="openConsentEvidenceSheet('${esc(c.case_id)}', '${esc(source)}')">Add evidence</button>
        <button class="btn btn-secondary btn-sm" onclick="generateDraftForActiveCase()">Complaint draft</button>
        <button class="btn btn-text btn-sm" onclick="exportCaseJson()">Export</button>
        <button class="btn btn-danger-outline btn-sm" onclick="confirmDeleteCaseSheet('${esc(c.case_id)}')">Delete</button>
      </div>
    </div>
    <div class="card">
      <strong>Timeline</strong>
      <ul class="t-caption" style="margin:8px 0 0 18px;">${(c.action_log || []).map((a) => `<li>${esc(a.action)} (${esc((a.timestamp || "").slice(0, 19))})</li>`).join("")}</ul>
    </div>
    <div id="caseDraftPreview"></div>`;
}

function openConsentEvidenceSheet(caseId, source) {
  openBottomSheet("Add evidence (consent required)", `
    <p class="t-body" style="margin-top:0;">Evidence is stored encrypted only with your explicit consent for each file.</p>
    <div class="field"><label for="evFile">Select file</label><input id="evFile" class="input" type="file"></div>
    <label class="checklist-row" style="cursor:pointer;">
      <input type="checkbox" id="evConsent" style="width:22px;height:22px;">
      <span>I explicitly consent to store this evidence file.</span>
    </label>
    <button class="btn btn-primary btn-full" onclick="uploadEvidenceConfirm('${esc(caseId)}', '${esc(source)}')">Save evidence</button>
  `);
}

async function uploadEvidenceConfirm(caseId, source) {
  if (!document.getElementById("evConsent").checked) return showToast("Explicit consent is required.");
  const file = document.getElementById("evFile").files[0];
  if (source === "server" && state.token) {
    const fd = new FormData();
    fd.append("explicit_consent_granted", "true");
    fd.append("evidence_type", "screenshot");
    if (file) fd.append("file", file);
    await apiRequest(`/api/cases/${encodeURIComponent(caseId)}/evidence`, { method: "POST", body: fd });
    closeBottomSheet();
    showToast("Evidence saved");
    openCaseDetail(caseId, source);
    return;
  }
  const c = state.guestCases.find((x) => x.case_id === caseId);
  if (c) {
    c.action_log.push({ timestamp: new Date().toISOString(), action: `Consented evidence recorded: ${file ? file.name : "note"}` });
    localStorage.setItem("cg_guest_cases", JSON.stringify(state.guestCases));
  }
  closeBottomSheet();
  showToast("Evidence saved");
  openCaseDetail(caseId, source);
}

async function generateDraftForActiveCase() {
  const c = state.__activeCase;
  if (!c) return;
  const res = await apiRequest("/api/complaints/draft", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      case_id: c.case_id.startsWith("LOCAL-") ? null : c.case_id,
      category: c.category || "general_scam",
      incident_datetime: new Date().toISOString(),
      description: c.description,
      approved_by_user: true,
    }),
  });
  state.__lastDraftText = res.draft_text;
  document.getElementById("caseDraftPreview").innerHTML = `
    <div class="card">
      <strong>Complaint draft (not an official FIR)</strong>
      <pre class="t-caption" style="white-space:pre-wrap;background:var(--bg);padding:12px;border-radius:12px;overflow:auto;">${esc(res.draft_text)}</pre>
      <button class="btn btn-secondary btn-sm" onclick="navigator.clipboard.writeText(state.__lastDraftText || ''); showToast('Draft copied');">Copy draft</button>
    </div>`;
}

function exportCaseJson() {
  const c = state.__activeCase || { case_id: "case" };
  const blob = new Blob([JSON.stringify(c, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${c.case_id}.json`;
  a.click();
  showToast("Case exported");
}

function confirmDeleteCaseSheet(caseId) {
  openBottomSheet("Delete this case?", `
    <p class="t-body" style="margin-top:0;">This removes the case from this device. This cannot be undone.</p>
    <div class="grid-2">
      <button class="btn btn-secondary" onclick="closeBottomSheet()">Cancel</button>
      <button class="btn btn-danger" onclick="deleteGuestCase('${esc(caseId)}')">Delete case</button>
    </div>
  `);
}

function deleteGuestCase(caseId) {
  state.guestCases = state.guestCases.filter((x) => x.case_id !== caseId);
  localStorage.setItem("cg_guest_cases", JSON.stringify(state.guestCases));
  closeBottomSheet();
  showToast("Case deleted");
  loadCasesScreen();
}

// --- 6.8 Learn Screen ---
async function loadLearnScreen() {
  if (!state.knowledgeData) {
    state.knowledgeData = await apiRequest("/api/knowledge/overview");
  }
  const sotd = state.knowledgeData.scam_of_the_day || [];
  document.getElementById("learnScamOfDay").innerHTML = sotd.slice(0, 1).map((s) => `
    <div class="card" style="border-color:var(--warning);">
      <span class="chip" style="background:var(--warning);color:var(--on-light);margin-bottom:8px;">Scam of the day</span>
      <h3 class="t-title">${esc(s.title)}</h3>
      <p class="t-body">${esc(s.summary)}</p>
      <ul class="t-caption" style="margin:0 0 0 18px;">${(s.prevention_steps || []).map((p) => `<li>${esc(p)}</li>`).join("")}</ul>
    </div>`).join("");
  filterLearnArticles(document.getElementById("learnSearchInput").value || "");
  if (!state.quizQuestions.length) startQuizFlow("all");
}

function filterLearnArticles(q) {
  if (!state.knowledgeData) return;
  const term = q.trim().toLowerCase();
  const all = [...(state.knowledgeData.scam_library || []), ...(state.knowledgeData.hygiene_articles || [])];
  const filtered = term ? all.filter((a) => `${a.title} ${a.summary} ${a.category}`.toLowerCase().includes(term)) : all.slice(0, 6);
  const root = document.getElementById("learnLibraryList");
  if (!filtered.length) {
    root.innerHTML = `<p class="t-caption">No guides match "${esc(q)}".</p>`;
    return;
  }
  root.innerHTML = filtered.map((a) => `
    <div class="card-hi">
      <strong>${esc(a.title)}</strong>
      <p class="t-caption" style="margin:4px 0 6px;">${esc(a.summary)}</p>
      ${(a.warning_signs && a.warning_signs.length) ? `<div class="t-caption">Watch for: ${esc(a.warning_signs[0])}</div>` : ""}
    </div>`).join("");
}

async function startQuizFlow(topic) {
  const res = await apiRequest(`/api/knowledge/quizzes?topic=${encodeURIComponent(topic)}`);
  state.quizQuestions = res.questions || [];
  state.quizIndex = 0;
  state.quizAnswers = {};
  state.quizFeedbackShown = false;
  renderQuizQuestion();
}

function renderQuizQuestion() {
  const root = document.getElementById("quizFlowRoot");
  if (!state.quizQuestions.length) {
    root.innerHTML = `<p class="t-caption">No quiz questions available.</p>`;
    return;
  }
  if (state.quizIndex >= state.quizQuestions.length) {
    submitSingleQuizTotal();
    return;
  }
  const q = state.quizQuestions[state.quizIndex];
  const chosen = state.quizAnswers[q.id];
  root.innerHTML = `
    <div class="t-caption" style="margin-bottom:6px;">Question ${state.quizIndex + 1} of ${state.quizQuestions.length} • ${esc(q.topic.replace(/_/g, " "))}</div>
    <p class="t-body" style="font-weight:700;">${esc(q.question_text)}</p>
    <div style="display:flex;flex-direction:column;gap:8px;">
      ${q.options.map((o) => `
        <button type="button" class="btn ${chosen === o.key ? "btn-primary" : "btn-secondary"} btn-full" style="justify-content:flex-start;text-align:left;height:auto;padding:12px 14px;" onclick="pickQuizOption('${esc(q.id)}', '${esc(o.key)}')">
          ${esc(o.text)}
        </button>`).join("")}
    </div>
    <div id="quizInlineExplanation" style="margin-top:12px;"></div>
    <div style="margin-top:12px;">
      <button class="btn btn-primary btn-full" onclick="nextQuizQuestion()" ${chosen ? "" : "disabled"}>${state.quizIndex + 1 < state.quizQuestions.length ? "Next question" : "See score"}</button>
    </div>`;
}

function pickQuizOption(qid, key) {
  state.quizAnswers[qid] = key;
  renderQuizQuestion();
}

function nextQuizQuestion() {
  state.quizIndex++;
  renderQuizQuestion();
}

async function submitSingleQuizTotal() {
  const topic = document.getElementById("quizTopicSelect").value;
  const res = await apiRequest("/api/knowledge/quizzes/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ topic, answers: state.quizAnswers }),
  });
  document.getElementById("quizFlowRoot").innerHTML = `
    <div class="card-hi">
      <h4 class="t-title">Score: ${res.score} / ${res.total_questions} (${res.percentage}%)</h4>
      <ul class="t-caption" style="margin:8px 0 14px 18px;">
        ${res.breakdown.map((b, i) => `<li>Q${i + 1}: ${b.is_correct ? "Correct" : `Answer: ${esc(b.correct_key)}`} — ${esc(b.explanation)}</li>`).join("")}
      </ul>
      <button class="btn btn-secondary btn-full" onclick="startQuizFlow('${esc(topic)}')">Try again</button>
    </div>`;
}

// --- 6.9 Settings ---
function applyThemeAndLanguageClasses() {
  document.body.classList.toggle("simple-mode", state.simpleMode);
  document.body.classList.remove("lang-hi", "lang-ml", "lang-ta", "lang-mr");
  if (["hi", "ml", "ta", "mr"].includes(state.lang)) {
    document.body.classList.add(`lang-${state.lang}`);
  }
  const sBtn = document.getElementById("simpleModeToggleBtn");
  if (sBtn) sBtn.textContent = state.simpleMode ? "On" : "Off";
  const oBtn = document.getElementById("offlineToggleBtn");
  if (oBtn) oBtn.textContent = state.offlineMode ? "On" : "Off";
  const lSel = document.getElementById("settingsLangSelect");
  if (lSel) lSel.value = state.lang;
}

function toggleSimpleMode() {
  state.simpleMode = !state.simpleMode;
  localStorage.setItem("cg_simple", String(state.simpleMode));
  applyThemeAndLanguageClasses();
  showToast(state.simpleMode ? "Simple mode enabled" : "Simple mode disabled");
}

async function toggleOfflineMode() {
  state.offlineMode = !state.offlineMode;
  localStorage.setItem("cg_offline", String(state.offlineMode));
  if (state.offlineMode) await ensureOnDeviceModel();
  applyThemeAndLanguageClasses();
  showToast(state.offlineMode ? "On-device check enabled" : "Server check enabled");
}

async function changeAppLanguage(lang) {
  state.lang = lang;
  localStorage.setItem("cg_lang", lang);
  applyThemeAndLanguageClasses();
  try {
    const res = await apiRequest(`/api/i18n/${encodeURIComponent(lang)}`);
    document.getElementById("uiGetHelpLabel").textContent = lang === "en" ? "Get help" : res.strings.emergency_112.split(" ")[0] === "Call" ? "Get help" : res.strings.scammed_btn;
  } catch { /* fallback */ }
  showToast("Language updated");
}

function renderSettingsScreen() {
  applyThemeAndLanguageClasses();
  const box = document.getElementById("settingsAccountCard");
  if (!state.token) {
    box.innerHTML = `
      <h3 class="t-title">Account &amp; privacy</h3>
      <p class="t-caption" style="margin-top:0;">You are using guest mode. Core checks never require an account.</p>
      <button class="btn btn-primary btn-full" onclick="navigate('auth')">Sign in or create account</button>`;
    return;
  }
  box.innerHTML = `
    <h3 class="t-title">Signed in</h3>
    <p class="t-caption" style="margin-top:0;">Account: ${esc(state.user?.username || "Signed-in user")}</p>
    <div class="grid-2">
      <button class="btn btn-secondary" onclick="signOutUser()">Sign out</button>
      <button class="btn btn-danger-outline" onclick="openDeleteAccountSheet()">Delete account</button>
    </div>`;
}

function signOutUser() {
  state.token = null;
  state.user = null;
  localStorage.removeItem("cg_token");
  showToast("Signed out");
  renderSettingsScreen();
}

function openDeleteAccountSheet() {
  openBottomSheet("Delete account permanently", `
    <p class="t-body" style="margin-top:0;">Type <strong>DELETE</strong> to permanently remove your account and personal history.</p>
    <div class="field"><label for="confirmDeleteTxt">Confirmation</label><input id="confirmDeleteTxt" class="input" type="text" placeholder="Type DELETE"></div>
    <button class="btn btn-danger btn-full" onclick="confirmDeleteAccount()">Delete my account</button>
  `);
}

async function confirmDeleteAccount() {
  if (document.getElementById("confirmDeleteTxt").value.trim() !== "DELETE") {
    return showToast("Type DELETE to confirm.");
  }
  await apiRequest("/api/account", { method: "DELETE" });
  closeBottomSheet();
  signOutUser();
  navigate("check");
}

// --- Extended Tools (WhatsApp, Lookup, Breach, Admin) ---
async function runWhatsappAnalysis() {
  const raw_text = document.getElementById("waChatInput").value.trim();
  if (!raw_text) return;
  const res = await apiRequest("/api/analyze/whatsapp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ raw_text }),
  });
  const a = res.analysis;
  const meta = RISK_META[a.risk_level] || RISK_META.Low;
  document.getElementById("waOutput").innerHTML = `
    <div class="card-hi">
      <span class="risk-pill ${meta.pillClass}">${esc(a.risk_level)} risk</span>
      <p class="t-body">${esc(a.explanation)}</p>
      <div class="t-caption">${a.message_count} messages analyzed</div>
    </div>`;
}

async function runWhatsappFileAnalysis(event) {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  const res = await apiRequest("/api/analyze/whatsapp/upload", { method: "POST", body: fd });
  document.getElementById("waOutput").innerHTML = `
    <div class="card-hi"><strong>${esc(res.analysis.risk_level)} risk</strong><p class="t-caption">${esc(res.analysis.explanation)}</p></div>`;
}

async function runCommunityLookup() {
  const t = document.getElementById("extLookupType").value;
  const v = document.getElementById("extLookupValue").value.trim();
  if (!v) return;
  const res = await apiRequest(`/api/lookup?identifier_type=${encodeURIComponent(t)}&value=${encodeURIComponent(v)}`);
  document.getElementById("extLookupOutput").innerHTML = `
    <div class="card-hi">
      <strong>${res.found ? `${res.total_report_count} unverified community report(s)` : "No community reports found"}</strong>
      <p class="t-caption">${esc(res.disclaimer)}</p>
    </div>`;
}

async function submitCommunityReport() {
  const t = document.getElementById("extLookupType").value;
  const v = document.getElementById("extLookupValue").value.trim();
  if (!v) return;
  await apiRequest("/api/lookup/report", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier_type: t, identifier_value: v }),
  });
  showToast("Submitted as unverified report");
  runCommunityLookup();
}

async function submitCommunityAppeal() {
  const t = document.getElementById("extLookupType").value;
  const v = document.getElementById("extLookupValue").value.trim();
  if (!v) return;
  try {
    await apiRequest("/api/lookup/appeal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier_type: t, identifier_value: v, appeal_reason: "Owner moderation review request" }),
    });
    showToast("Appeal submitted");
  } catch (err) {
    showToast(err.message);
  }
}

function checkLocalPassword(pwd) {
  const out = document.getElementById("localPwdFeedback");
  if (!pwd) { out.textContent = ""; return; }
  let s = 0;
  if (pwd.length >= 12) s++;
  if (/[A-Z]/.test(pwd)) s++;
  if (/[a-z]/.test(pwd)) s++;
  if (/[0-9]/.test(pwd)) s++;
  if (/[^A-Za-z0-9]/.test(pwd)) s++;
  out.textContent = `Strength: ${["Very weak", "Weak", "Fair", "Good", "Strong", "Very strong"][s]} (${pwd.length} characters, checked locally).`;
}

async function runBreachLookup() {
  const identifier = document.getElementById("breachInput").value.trim();
  if (!identifier) return;
  const type = identifier.includes("@") ? "email" : "phone";
  const res = await apiRequest("/api/privacy/breach-check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier, identifier_type: type }),
  });
  document.getElementById("breachResultBox").innerHTML = `
    <div class="card-hi">
      <strong>${res.breach_found ? "Breach advisory match found" : "No match in local advisory index"}</strong>
      <div class="t-caption">${esc(res.privacy_guarantee)}</div>
    </div>`;
}

async function loadAdminPanel() {
  const box = document.getElementById("adminMetricsBox");
  try {
    const [ana, mod] = await Promise.all([apiRequest("/api/admin/analytics"), apiRequest("/api/admin/models")]);
    const rows = Object.entries(mod.evaluation_report.models || {}).map(([k, v]) => {
      const best = v.best_model || "ensemble";
      const tm = v.candidates && v.candidates[best] ? v.candidates[best].test : v;
      return `<tr><td>${esc(k)}</td><td>${esc(best)}</td><td>${esc(tm.precision ?? tm.category_multilabel?.micro_f1 ?? "-")}</td><td>${esc(tm.recall ?? "-")}</td><td>${esc(tm.f1 ?? "-")}</td></tr>`;
    }).join("");
    box.innerHTML = `
      <div class="t-caption" style="margin-bottom:8px;">Total scans: ${ana.anonymized_summary.total_scans} • Flagged: ${ana.anonymized_summary.total_scams_detected}</div>
      <div class="table-scroll"><table><thead><tr><th>Task</th><th>Model</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (err) {
    box.innerHTML = `<div class="t-caption" style="color:var(--danger-text);">${esc(err.message)}</div>`;
  }
}

// --- Boot ---
window.addEventListener("DOMContentLoaded", () => {
  applyThemeAndLanguageClasses();
  renderRecentChecks();

  const params = new URLSearchParams(window.location.search);
  const sharedText = [params.get("title"), params.get("text"), params.get("url")].filter(Boolean).join(" ").trim();
  if (sharedText) {
    document.getElementById("checkInput").value = sharedText;
    onCheckInputChange();
    runPrimaryCheck();
    return;
  }

  const init = document.body.getAttribute("data-initial-tab") || "detect";
  const tabMap = { detect: "check", scammed: "emergency", whatsapp: "tools", support: "support", admin: "tools" };
  navigate(tabMap[init] || "check");
});
