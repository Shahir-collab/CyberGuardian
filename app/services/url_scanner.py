"""Website & URL Security Scanner (SRS Module 2: 3.7, 3.10) using tldextract + XGBoost/RF + brand checks."""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import numpy as np
import requests
from sqlalchemy.orm import Session

from app.config import MODELS_DIR
from ml.url_features import TRUSTED_BRANDS, extract_url_components

_URL_XGB = None
_URL_RF = None


def _load_url_models() -> None:
    global _URL_XGB, _URL_RF
    if _URL_XGB is None:
        xgb_path = MODELS_DIR / "url_xgb_clf.joblib"
        if xgb_path.exists():
            _URL_XGB = joblib.load(xgb_path)
    if _URL_RF is None:
        rf_path = MODELS_DIR / "url_rf_clf.joblib"
        if rf_path.exists():
            _URL_RF = joblib.load(rf_path)


def _is_public_routable_host(host: str) -> bool:
    """Block SSRF against loopback, private, link-local, or multicast targets."""
    if not host or host in ("localhost", "localhost.localdomain"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0]
                ip = ipaddress.ip_address(addr)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                    return False
            return True
        except Exception:
            return False


def _inspect_live_redirects(url: str) -> dict[str, Any]:
    """Optional opt-in safe HEAD redirect check with strict SSRF & timeout guards."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not _is_public_routable_host(parsed.hostname or ""):
        return {"checked": False, "reason": "Skipped non-public or unsupported scheme"}
    try:
        resp = requests.head(url, allow_redirects=True, timeout=3.0, headers={"User-Agent": "CyberGuardianURLScanner/2.1"})
        chain = [r.url for r in resp.history] + [resp.url]
        return {
            "checked": True,
            "redirect_count": len(resp.history),
            "final_url": resp.url,
            "chain": chain[:5],
            "status_code": resp.status_code,
        }
    except Exception as exc:
        return {"checked": False, "reason": f"Live check unavailable ({type(exc).__name__})"}


def analyze_url(url: str, db: Session | None = None, check_live_redirect: bool = False) -> dict[str, Any]:
    """Analyze a URL using structural rules, community reports, and trained XGBoost/RF models."""
    _load_url_models()
    comp = extract_url_components(url)
    normalized_url = comp["normalized_url"]
    feat_vec = np.array([comp["feature_vector"]], dtype=np.float32)

    xgb_prob = None
    rf_prob = None
    if _URL_XGB is not None:
        xgb_prob = float(_URL_XGB["model"].predict_proba(feat_vec)[0, 1])
    if _URL_RF is not None:
        rf_prob = float(_URL_RF["model"].predict_proba(feat_vec)[0, 1])

    ml_probs = [p for p in (xgb_prob, rf_prob) if p is not None]
    ml_prob = float(np.mean(ml_probs)) if ml_probs else 0.0

    indicators: list[str] = []
    heuristic_score = 0

    # Check if host matches an official brand domain cleanly
    is_verified_official = False
    verified_brand_name = None
    for brand, official_domains in TRUSTED_BRANDS.items():
        if any(comp["registered_domain"] == od or comp["host"] == od or comp["host"].endswith("." + od) for od in official_domains):
            is_verified_official = True
            verified_brand_name = brand
            break

    if not comp["has_https"]:
        heuristic_score += 18
        indicators.append("Does not use HTTPS encryption")
    if comp["is_ip"]:
        heuristic_score += 32
        indicators.append("Uses raw IP address instead of a registered domain name")
    if comp["is_shortener"]:
        heuristic_score += 24
        indicators.append("Uses a URL shortener that hides the final destination")
    if comp["suspicious_tld"]:
        heuristic_score += 22
        indicators.append(f"Uses high-abuse top-level domain (.{comp['suffix']})")
    if comp["has_punycode"]:
        heuristic_score += 28
        indicators.append("Contains Punycode (xn--) homograph encoding")
    if comp["has_obfuscation"]:
        heuristic_score += 20
        indicators.append("Contains URL obfuscation characters (@ or percent-encoding)")
    if comp["brand_impersonation_mismatch"]:
        heuristic_score += 42
        if comp["typosquat_brand"]:
            indicators.append(f"Possible typosquatting / lookalike impersonating '{comp['typosquat_brand']}'")
        else:
            indicators.append(f"Mentions brand ({', '.join(comp['matched_brands'])}) on an unofficial domain '{comp['registered_domain']}'")
    if comp["has_redirect_param"]:
        heuristic_score += 14
        indicators.append("Contains open-redirect query parameter")
    if len(comp["suspicious_keywords"]) >= 2 and not is_verified_official:
        heuristic_score += min(25, len(comp["suspicious_keywords"]) * 8)
        indicators.append(f"Contains phishing action keywords: {', '.join(comp['suspicious_keywords'][:5])}")

    # Check community reported domains (AF-06)
    community_reports = 0
    if db is not None and comp["registered_domain"]:
        from app.models_db import ReportedIdentifier
        matches = (
            db.query(ReportedIdentifier)
            .filter(
                ReportedIdentifier.identifier_type == "domain",
                ReportedIdentifier.identifier_value.in_([comp["registered_domain"], comp["host"]]),
                ReportedIdentifier.moderation_status != "removed",
            )
            .all()
        )
        community_reports = sum(m.report_count for m in matches)
        if community_reports > 0:
            heuristic_score += 25
            indicators.append(f"Reported in unverified community database ({community_reports} report(s))")

    redirect_info = _inspect_live_redirects(normalized_url) if check_live_redirect else {"checked": False}
    if redirect_info.get("checked") and redirect_info.get("redirect_count", 0) >= 2:
        heuristic_score += 15
        indicators.append(f"Multiple redirects observed ({redirect_info['redirect_count']} hops)")

    # Combine ML probability & heuristic rules cleanly
    # If verified official brand domain over HTTPS without suspicious redirect/obfuscation, keep false positives minimal
    if is_verified_official and comp["has_https"] and not comp["has_obfuscation"] and not comp["has_redirect_param"] and community_reports == 0:
        combined_score = int(min(20, heuristic_score + ml_prob * 12))
    else:
        ml_contribution = int(ml_prob * 55) if ml_probs else 0
        combined_score = int(min(100, max(heuristic_score, int(heuristic_score * 0.65 + ml_contribution))))
        if heuristic_score >= 40 and ml_prob < 0.35:
            combined_score = max(combined_score, min(95, heuristic_score + 10))

    if combined_score >= 78:
        risk_level = "Critical"
        is_malicious = True
    elif combined_score >= 52:
        risk_level = "High"
        is_malicious = True
    elif combined_score >= 25:
        risk_level = "Medium"
        is_malicious = False
    else:
        risk_level = "Low"
        is_malicious = False

    confidence = round(float(max(ml_prob, combined_score / 100.0) if is_malicious else max(1.0 - ml_prob, 1.0 - combined_score / 100.0)), 4)
    needs_human_review = (0.38 <= confidence <= 0.64) or (bool(indicators) and not is_malicious and ml_prob >= 0.5)

    possible_impersonation = comp["typosquat_brand"] or (
        comp["matched_brands"][0] if comp["brand_impersonation_mismatch"] and comp["matched_brands"] else None
    )

    if is_malicious:
        recommended_actions = [
            "Do NOT open this link or enter passwords, OTPs, Aadhaar, PAN, or card details.",
            "Close the tab immediately if already open and avoid downloading any file/APK.",
            "Verify directly by typing the official website address manually in a new tab.",
            "Report the URL via CyberGuardian or https://cybercrime.gov.in/.",
        ]
        explanation = (
            f"Flagged as {risk_level} risk ({combined_score}/100) based on {len(indicators)} indicator(s)"
            + (f" and ML URL model score ({ml_prob:.2f})." if ml_probs else ".")
        )
    elif risk_level == "Medium":
        recommended_actions = [
            "Proceed with caution — verify the domain spelling carefully before interacting.",
            "Do not submit banking credentials or OTPs unless confirmed via an official channel.",
        ]
        explanation = "Moderate risk indicators detected. Verify domain authenticity independently before sharing sensitive details."
    else:
        # SRS 3.10: Never claim a site is safe merely because nothing was detected!
        recommended_actions = [
            "Always confirm the domain name in your browser address bar and verify HTTPS before logging in.",
            "Never enter OTPs or UPI PINs unless you initiated the action yourself.",
        ]
        if is_verified_official:
            explanation = (
                f"Domain matches known official pattern for '{verified_brand_name}' over HTTPS with no phishing indicators detected. "
                "Even so, no automated scan guarantees safety — confirm the exact address bar before entering credentials."
            )
        else:
            explanation = (
                "No known phishing indicators were detected by automated checks, which does NOT guarantee the site is safe. "
                "Verify the organization independently before entering personal or financial information."
            )

    return {
        "url": url,
        "normalized_url": normalized_url,
        "domain_info": {
            "host": comp["host"],
            "registered_domain": comp["registered_domain"],
            "subdomain": comp["subdomain"],
            "tld": comp["suffix"],
            "has_https": comp["has_https"],
            "is_ip": comp["is_ip"],
            "is_shortener": comp["is_shortener"],
            "query_params": comp["query_params"],
            "official_brand_match": verified_brand_name if is_verified_official else None,
        },
        "risk_level": risk_level,
        "risk_score": combined_score,
        "is_malicious": is_malicious,
        "confidence": confidence,
        "ml_scores": {
            "xgboost_phishing_prob": round(xgb_prob, 4) if xgb_prob is not None else None,
            "random_forest_phishing_prob": round(rf_prob, 4) if rf_prob is not None else None,
        },
        "indicators": indicators,
        "possible_impersonation": possible_impersonation,
        "community_reports_count": community_reports,
        "redirect_check": redirect_info,
        "explanation": explanation,
        "safety_guarantee_disclaimer": "Automated URL checks can miss newly created or compromised sites; absence of indicators does not prove a site is safe.",
        "recommended_actions": recommended_actions,
        "needs_human_review": needs_human_review,
    }
