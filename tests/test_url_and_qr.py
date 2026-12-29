"""Unit & API tests for URL Scanner (Module 2) and QR/UPI Scanner (SRS 3.9)."""

from __future__ import annotations

import io
import qrcode


def test_url_scanner_phishing_and_typosquatting(client):
    phish_urls = [
        "http://192.168.1.44/sbi-login/kyc.php",
        "http://onlinesbi-kyc-verify.xyz/update?next=http://evil.tk",
        "https://bit.ly/3fakekyc",
        "https://hdfcbank-secure.top/otp",
        "https://hdfcbanl.com/login",  # typosquatting
    ]
    for u in phish_urls:
        resp = client.post("/api/analyze/url", json={"url": u})
        assert resp.status_code == 200
        a = resp.json()["analysis"]
        assert a["risk_level"] in ("Medium", "High", "Critical"), f"Expected elevated risk for {u}, got {a}"
        assert len(a["indicators"]) >= 1
        assert "safety_guarantee_disclaimer" in a


def test_url_scanner_never_claims_guaranteed_safe(client):
    resp = client.post("/api/analyze/url", json={"url": "https://www.onlinesbi.sbi/"})
    assert resp.status_code == 200
    a = resp.json()["analysis"]
    assert a["is_malicious"] is False
    assert a["risk_level"] == "Low"
    assert "does not guarantee" in a["explanation"].lower() or "no automated scan guarantees safety" in a["explanation"].lower()


def test_qr_scanner_image_and_upi_payment_warning(client):
    upi_payload = "upi://pay?pa=scammer99@okaxis&pn=RefundClaim&am=4500&cu=INR&tn=ReceiveRefundNow"
    img = qrcode.make(upi_payload)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)

    resp = client.post(
        "/api/analyze/qr",
        files={"file": ("test_qr.png", buf.getvalue(), "image/png")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["qr_found"] is True
    q = data["results"][0]
    assert q["qr_type"] == "upi_payment"
    assert q["initiates_payment"] is True
    assert q["is_suspicious"] is True
    assert q["payee_details"]["vpa"] == "scammer99@okaxis"
    assert q["payee_details"]["amount"] == "4500"
    assert "initiates an outgoing payment" in q["payment_warning"].lower()
    assert "does not mean you will receive money" in q["payment_warning"].lower()


def test_qr_malformed_upi_payload(client):
    resp = client.post("/api/analyze/qr-payload", json={"qr_payload": "upi://pay?pa=not_a_vpa&am=-50"})
    assert resp.status_code == 200
    q = resp.json()["analysis"]
    assert q["malformed"] is True
    assert q["is_suspicious"] is True
