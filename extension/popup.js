function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

document.addEventListener("DOMContentLoaded", async () => {
  const statusEl = document.getElementById("tabStatus");
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  if (!tab || !tab.url || !/^https?:/i.test(tab.url)) {
    statusEl.textContent = "Open an HTTP/HTTPS web page to scan its URL and form structure.";
  } else {
    chrome.runtime.sendMessage({ type: "CG_ANALYZE_URL", url: tab.url }, (resp) => {
      const a = resp && resp.analysis ? resp.analysis : inspectUrlLocally(tab.url);
      chrome.tabs.sendMessage(tab.id, { type: "CG_INSPECT_PAGE" }, (domInfo) => {
        const extraInds = domInfo && domInfo.indicators ? domInfo.indicators : [];
        const allInds = [...new Set([...(a.indicators || []), ...extraInds])];
        statusEl.className = `card risk-${a.risk_level}`;
        statusEl.innerHTML = `
          <strong>${esc(a.risk_level)} Risk (${esc(a.risk_score)}/100)</strong>
          <div>Mode: ${esc(resp ? resp.mode : "offline")}</div>
          <p>${esc(a.explanation || a.safety_notice)}</p>
          ${allInds.length ? `<ul>${allInds.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>` : ""}
          <small>Zero passwords, OTPs, or form inputs are collected.</small>
        `;
      });
    });
  }

  document.getElementById("scanTextBtn").addEventListener("click", async () => {
    const text = document.getElementById("quickText").value.trim();
    const out = document.getElementById("quickResult");
    if (!text) return;
    try {
      const resp = await fetch("http://localhost:8000/api/analyze/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, source_type: "extension" }),
      });
      const data = await resp.json();
      const a = data.analysis;
      out.className = `card risk-${a.risk_level}`;
      out.innerHTML = `<strong>${esc(a.risk_level)} (${esc(a.risk_score)}/100)</strong><p>${esc(a.explanation)}</p>`;
    } catch {
      out.className = "card risk-Medium";
      out.textContent = "Backend unreachable; checking links locally: " +
        (text.includes("http") ? inspectUrlLocally(text.match(/https?:\/\/\S+/)?.[0] || "").risk_level : "Connect backend for full NLP scan.");
    }
  });
});
