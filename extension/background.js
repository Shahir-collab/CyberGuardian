/* CyberGuardian AI Manifest V3 Background Service Worker */
importScripts("on_device_detector.js");

const DEFAULT_API_BASE = "http://localhost:8000/api";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "cg-scan-selection",
    title: "Scan with CyberGuardian AI",
    contexts: ["selection", "link"],
  });
});

async function getApiBase() {
  const res = await chrome.storage.local.get(["cgApiBase"]);
  return res.cgApiBase || DEFAULT_API_BASE;
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  const payload = info.linkUrl ? { url: info.linkUrl } : { text: info.selectionText || "" };
  const apiBase = await getApiBase();
  try {
    const resp = await fetch(`${apiBase}/share-check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...payload, source_app: "chrome_extension_context_menu" }),
    });
    const data = await resp.json();
    await chrome.storage.local.set({ cgLastScanResult: data });
  } catch {
    if (payload.url) {
      const localRes = inspectUrlLocally(payload.url);
      await chrome.storage.local.set({ cgLastScanResult: { url_analysis: localRes, offline: true } });
    }
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "CG_ANALYZE_URL") {
    (async () => {
      const apiBase = await getApiBase();
      try {
        const resp = await fetch(`${apiBase}/analyze/url`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: msg.url }),
        });
        const data = await resp.json();
        sendResponse({ ok: true, mode: "backend", analysis: data.analysis });
      } catch {
        sendResponse({ ok: true, mode: "offline_local", analysis: inspectUrlLocally(msg.url) });
      }
    })();
    return true;
  }
  return false;
});
