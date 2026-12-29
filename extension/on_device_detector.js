/* CyberGuardian AI Extension On-Device URL & Text Detector (SRS 3.8, 3.10, AF-10)
 * Strictly never reads passwords, OTPs, or form input values.
 */

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "cutt.ly", "is.gd"]);
const SUSPICIOUS_TLDS = new Set(["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work", "buzz", "icu", "vip"]);
const PROTECTED_BRANDS = {
  sbi: ["onlinesbi.sbi", "sbi.co.in"],
  hdfc: ["hdfcbank.com"],
  icici: ["icicibank.com"],
  axis: ["axisbank.com"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  google: ["google.com"],
  amazon: ["amazon.in", "amazon.com"],
  uidai: ["uidai.gov.in"],
  incometax: ["incometax.gov.in"],
  cybercrime: ["cybercrime.gov.in"],
};

function inspectUrlLocally(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { risk_level: "High", risk_score: 70, indicators: ["Malformed URL"], is_malicious: true };
  }
  const host = parsed.hostname.toLowerCase();
  const tld = host.split(".").pop() || "";
  const indicators = [];
  let score = 0;

  if (parsed.protocol !== "https:") {
    score += 20;
    indicators.push("Connection is not HTTPS");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 35;
    indicators.push("Uses raw IP address instead of domain name");
  }
  if (SHORTENERS.has(host)) {
    score += 25;
    indicators.push("URL shortener hides final destination");
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    score += 25;
    indicators.push(`High-abuse top-level domain (.${tld})`);
  }
  if (host.includes("xn--")) {
    score += 30;
    indicators.push("Punycode lookalike domain encoding");
  }
  for (const [brand, officialList] of Object.entries(PROTECTED_BRANDS)) {
    const isOfficial = officialList.some((d) => host === d || host.endsWith("." + d));
    if (host.includes(brand) && !isOfficial) {
      score += 45;
      indicators.push(`Possible '${brand}' brand impersonation on unofficial host '${host}'`);
      break;
    }
  }
  const risk_score = Math.min(100, score);
  const risk_level = risk_score >= 75 ? "Critical" : risk_score >= 50 ? "High" : risk_score >= 25 ? "Medium" : "Low";
  return {
    url: rawUrl,
    host,
    risk_score,
    risk_level,
    is_malicious: risk_score >= 50,
    indicators,
    safety_notice: "No guarantee of safety even when no indicators are detected (SRS 3.10).",
  };
}

if (typeof module !== "undefined") {
  module.exports = { inspectUrlLocally };
}
