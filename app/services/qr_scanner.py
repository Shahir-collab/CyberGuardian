"""QR Code & UPI Payment Link Decoder and Scam Analyzer (SRS 3.9)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np
from sqlalchemy.orm import Session

from app.services.url_scanner import analyze_url

_QR_DETECTOR = cv2.QRCodeDetector()
VPA_REGEX = re.compile(r"^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}$")


def decode_qr_from_image_bytes(image_bytes: bytes) -> list[str]:
    """Decode QR payloads from image bytes using OpenCV multi-pass preprocessing."""
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return []

    candidates = [img]
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    candidates.append(gray)
    # Upscale small QR images
    h, w = gray.shape[:2]
    if max(h, w) < 500:
        candidates.append(cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC))
    _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    candidates.append(thresh)

    decoded: list[str] = []
    for cand in candidates:
        try:
            ok, infos, _, _ = _QR_DETECTOR.detectAndDecodeMulti(cand)
            if ok and infos:
                for item in infos:
                    if item and item.strip() and item.strip() not in decoded:
                        decoded.append(item.strip())
                if decoded:
                    return decoded
        except Exception:
            pass
        try:
            single, _, _ = _QR_DETECTOR.detectAndDecode(cand)
            if single and single.strip() and single.strip() not in decoded:
                decoded.append(single.strip())
                return decoded
        except Exception:
            pass
    return decoded


def analyze_qr_payload(payload: str, db: Session | None = None) -> dict[str, Any]:
    """Inspect decoded QR payload: UPI payment links, payee details, malformed flags, and web URLs (SRS 3.9)."""
    raw = (payload or "").strip()
    if not raw:
        return {
            "valid": False,
            "payload": "",
            "qr_type": "empty",
            "initiates_payment": False,
            "risk_level": "High",
            "risk_score": 70,
            "indicators": ["Empty or unreadable QR payload"],
            "payment_warning": "Scanning an unknown QR code is unsafe. Never scan QR codes to receive money.",
            "explanation": "QR payload is empty or malformed.",
            "recommended_actions": ["Do not scan or approve unknown QR codes."],
        }

    lower = raw.lower()
    indicators: list[str] = []
    risk_score = 0

    # UPI Payment QR (upi://pay?... or upi://collect?...)
    if lower.startswith("upi://"):
        parsed = urlparse(raw)
        action = (parsed.netloc or "").lower()
        qs = parse_qs(parsed.query, keep_blank_values=True)
        pa = (qs.get("pa") or [""])[0].strip()
        pn = (qs.get("pn") or [""])[0].strip()
        am_str = (qs.get("am") or [""])[0].strip()
        cu = (qs.get("cu") or ["INR"])[0].strip()
        tn = (qs.get("tn") or [""])[0].strip()
        tr = (qs.get("tr") or [""])[0].strip()
        mc = (qs.get("mc") or [""])[0].strip()
        ref_url = (qs.get("url") or [""])[0].strip()

        initiates_payment = action in ("pay", "collect", "")
        malformed = False

        if not pa or not VPA_REGEX.match(pa):
            malformed = True
            risk_score += 35
            indicators.append("Malformed or missing payee UPI ID (pa parameter)")
        if not pn:
            risk_score += 12
            indicators.append("Payee display name (pn) is missing")
        if am_str:
            try:
                am_val = float(am_str)
                if am_val <= 0:
                    malformed = True
                    risk_score += 20
                    indicators.append("Invalid negative or zero payment amount encoded")
                elif am_val >= 10000:
                    risk_score += 15
                    indicators.append(f"Pre-filled high payment amount: INR {am_val:,.2f}")
            except ValueError:
                malformed = True
                risk_score += 25
                indicators.append(f"Malformed amount value '{am_str}'")

        # Check suspicious keywords in transaction note or payee name (classic receive-money/refund trap)
        note_combined = f"{pn} {tn}".lower()
        if any(w in note_combined for w in ("receive", "refund", "cashback", "prize", "lottery", "claim", "kyc", "reward", "winner")):
            risk_score += 45
            indicators.append(
                "Deceptive payment description: mentions refund/receive/prize/KYC inside an outgoing payment QR!"
            )

        # Check community reported UPI IDs (AF-06)
        community_reports = 0
        if db is not None and pa:
            from app.models_db import ReportedIdentifier
            matches = (
                db.query(ReportedIdentifier)
                .filter(
                    ReportedIdentifier.identifier_type == "upi",
                    ReportedIdentifier.identifier_value == pa.lower(),
                    ReportedIdentifier.moderation_status != "removed",
                )
                .all()
            )
            community_reports = sum(m.report_count for m in matches)
            if community_reports > 0:
                risk_score += 35
                indicators.append(f"Payee UPI ID '{pa}' has {community_reports} unverified community fraud report(s)")

        url_scan = analyze_url(ref_url, db=db) if ref_url else None
        if url_scan and url_scan["is_malicious"]:
            risk_score += 30
            indicators.append("Embedded UPI callback/reference URL flagged as suspicious")

        # UPI QRs always carry baseline caution because users confuse scan-to-pay with receiving money
        risk_score = min(100, max(risk_score, 20))
        if risk_score >= 70:
            risk_level = "Critical"
        elif risk_score >= 45:
            risk_level = "High"
        elif risk_score >= 25:
            risk_level = "Medium"
        else:
            risk_level = "Medium"  # Payment QRs always warrant explicit user verification

        payment_warning = (
            "IMPORTANT: Scanning this UPI QR code initiates an outgoing payment from your bank account and "
            "does NOT mean you will receive money. Never enter your UPI PIN to receive money or refunds."
        )
        return {
            "valid": not malformed,
            "payload": raw,
            "qr_type": "upi_payment",
            "upi_action": action or "pay",
            "initiates_payment": initiates_payment,
            "malformed": malformed,
            "payee_details": {
                "vpa": pa,
                "payee_name": pn or "Not specified",
                "amount": am_str or "User-entered",
                "currency": cu,
                "note": tn,
                "transaction_ref": tr,
                "merchant_code": mc,
                "reference_url": ref_url or None,
            },
            "community_reports_count": community_reports,
            "embedded_url_analysis": url_scan,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "is_suspicious": risk_score >= 45 or malformed,
            "indicators": indicators or ["Valid UPI payment request format — verify payee name and amount before paying"],
            "payment_warning": payment_warning,
            "explanation": (
                f"Decoded UPI {action or 'pay'} link payable TO '{pn or pa}' ({pa or 'unknown VPA'}). "
                + payment_warning
            ),
            "recommended_actions": [
                "STOP immediately if someone sent this QR claiming you will RECEIVE money, a refund, or a prize.",
                "Verify the exact Payee Name and UPI ID inside your UPI app before entering your PIN.",
                "Run 'Check Before You Pay' if you feel pressured or uncertain.",
            ],
        }

    # Web URL QR
    if re.match(r"^https?://", raw, re.IGNORECASE) or re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/|$)", raw, re.IGNORECASE):
        url_res = analyze_url(raw, db=db)
        return {
            "valid": True,
            "payload": raw,
            "qr_type": "web_url",
            "initiates_payment": False,
            "malformed": False,
            "payee_details": None,
            "embedded_url_analysis": url_res,
            "risk_level": url_res["risk_level"],
            "risk_score": url_res["risk_score"],
            "is_suspicious": url_res["is_malicious"],
            "indicators": url_res["indicators"] or ["QR code redirects to a web URL"],
            "payment_warning": (
                "This QR code opens a web link (not a direct UPI intent), which could still lead to a phishing or fake payment page. "
                "Scanning a QR never credits money to your account."
            ),
            "explanation": f"QR code encodes URL '{url_res['normalized_url']}'. {url_res['explanation']}",
            "recommended_actions": url_res["recommended_actions"],
        }

    # Other / malformed payload
    return {
        "valid": len(raw) >= 3,
        "payload": raw,
        "qr_type": "text_or_other",
        "initiates_payment": False,
        "malformed": "upi:" in lower or "http" in lower,
        "payee_details": None,
        "risk_level": "Medium" if ("upi" in lower or "pay" in lower) else "Low",
        "risk_score": 35 if ("upi" in lower or "pay" in lower) else 15,
        "is_suspicious": "upi" in lower or "pay" in lower,
        "indicators": ["Non-standard QR payload; inspect carefully before acting"],
        "payment_warning": "Scanning a QR code never deposits money into your bank account.",
        "explanation": "QR contains plain text or an unrecognized format. Treat unexpected payment instructions as suspicious.",
        "recommended_actions": ["Do not follow unknown payment or app-download prompts encoded in QR codes."],
    }
