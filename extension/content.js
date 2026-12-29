/* CyberGuardian AI Content Script (SRS 3.8)
 * Privacy Guarantee: Inspects page structure (form actions, password-field presence on HTTP/suspicious hosts,
 * meta-refresh redirects, title-brand mismatch) ONLY. NEVER accesses .value of any input, password, or OTP field.
 */

(() => {
  if (window.__cgContentLoaded) return;
  window.__cgContentLoaded = true;

  const BRAND_TITLES = ["state bank", "sbi", "hdfc", "icici", "axis bank", "paytm", "phonepe", "income tax", "aadhaar", "uidai", "rbi"];
  const OFFICIAL_HINTS = ["sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com", "phonepe.com", "gov.in", "rbi.org.in"];

  function inspectCurrentPageStructure() {
    const url = window.location.href;
    const host = window.location.hostname.toLowerCase();
    const isHttps = window.location.protocol === "https:";
    const forms = Array.from(document.querySelectorAll("form"));
    const passwordFields = document.querySelectorAll('input[type="password"]').length;
    const hasMetaRefresh = !!document.querySelector('meta[http-equiv="refresh" i]');
    const titleLower = (document.title || "").toLowerCase();

    const indicators = [];
    let score = 0;

    let crossOriginForm = false;
    for (const f of forms) {
      const action = (f.getAttribute("action") || "").trim();
      if (action.startsWith("http")) {
        try {
          const actionHost = new URL(action).hostname.toLowerCase();
          if (actionHost && actionHost !== host && !actionHost.endsWith("." + host)) {
            crossOriginForm = true;
          }
        } catch {
          // Ignore malformed form action
        }
      }
    }

    if (passwordFields > 0 && !isHttps) {
      score += 45;
      indicators.push("Login/password form served over insecure HTTP");
    }
    if (passwordFields > 0 && crossOriginForm) {
      score += 40;
      indicators.push("Login form submits credentials to a different external domain");
    }
    if (hasMetaRefresh) {
      score += 15;
      indicators.push("Page uses automatic meta-refresh redirect");
    }

    const isOfficial = OFFICIAL_HINTS.some((d) => host === d || host.endsWith("." + d));
    const claimedBrand = BRAND_TITLES.find((b) => titleLower.includes(b));
    if (claimedBrand && !isOfficial) {
      score += 45;
      indicators.push(`Page title mentions '${claimedBrand}' on unverified domain '${host}'`);
    }

    return {
      url,
      host,
      isHttps,
      passwordFieldsCount: passwordFields,
      crossOriginForm,
      hasMetaRefresh,
      pageScore: Math.min(100, score),
      indicators,
      credentialCollectionPolicy: "Zero password, OTP, or form input values were read or collected.",
    };
  }

  function showWarningBanner(indicators) {
    if (document.getElementById("cg-warning-banner") || !indicators.length) return;
    const banner = document.createElement("div");
    banner.id = "cg-warning-banner";
    banner.style.cssText =
      "position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#b91c1c;color:#fff;" +
      "padding:12px 18px;font-family:system-ui,sans-serif;font-size:14px;display:flex;" +
      "justify-content:space-between;align-items:center;box-shadow:0 4px 12px rgba(0,0,0,0.3);";
    const msgSpan = document.createElement("span");
    msgSpan.textContent = `CyberGuardian AI Warning: ${indicators.join(" | ")}. Do NOT enter passwords or OTPs.`;
    const closeBtn = document.createElement("button");
    closeBtn.textContent = "Dismiss";
    closeBtn.style.cssText = "background:#fff;color:#b91c1c;border:none;border-radius:6px;padding:6px 12px;font-weight:700;cursor:pointer;";
    closeBtn.onclick = () => banner.remove();
    banner.appendChild(msgSpan);
    banner.appendChild(closeBtn);
    document.body.prepend(banner);
  }

  const structReport = inspectCurrentPageStructure();
  if (structReport.pageScore >= 40) {
    showWarningBanner(structReport.indicators);
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === "CG_INSPECT_PAGE") {
      sendResponse(inspectCurrentPageStructure());
    }
    return false;
  });
})();
