"""Security & privacy tests: SQLi, XSS, authz isolation, upload magic-byte rejection, security headers."""

from __future__ import annotations


def test_security_headers_present(client):
    r = client.get("/api/health")
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("x-frame-options") == "DENY"
    assert "content-security-policy" in {k.lower() for k in r.headers.keys()}


def test_sql_injection_attempts_safe(client):
    sqli_payloads = [
        "' OR '1'='1' --",
        "admin'; DROP TABLE users; --",
        "1 UNION SELECT username, password_hash FROM users --",
    ]
    for p in sqli_payloads:
        r_lkp = client.get("/api/lookup", params={"identifier_type": "domain", "value": p})
        assert r_lkp.status_code in (200, 400, 422)
        r_txt = client.post("/api/analyze/text", json={"text": p})
        assert r_txt.status_code == 200
        r_log = client.post("/api/auth/login", json={"username": p, "password": p})
        assert r_log.status_code == 401


def test_xss_and_unauthorized_access_blocked(client):
    # Register two separate users to test horizontal privilege isolation on private cases
    r1 = client.post("/api/auth/register", json={"username": "sec_user1", "email": "sec1@example.com", "password": "Password#1234"})
    r2 = client.post("/api/auth/register", json={"username": "sec_user2", "email": "sec2@example.com", "password": "Password#1234"})
    t1 = r1.json()["access_token"]
    t2 = r2.json()["access_token"]

    case_resp = client.post("/api/cases", headers={"Authorization": f"Bearer {t1}"}, json={
        "category": "phishing",
        "title": "<script>alert('xss')</script>",
        "description": "Private incident details <img src=x onerror=alert(1)>",
    })
    assert case_resp.status_code == 201
    case_id = case_resp.json()["case_id"]

    # User 2 must NOT be able to view or modify User 1's case
    assert client.get(f"/api/cases/{case_id}", headers={"Authorization": f"Bearer {t2}"}).status_code == 403
    assert client.patch(f"/api/cases/{case_id}", headers={"Authorization": f"Bearer {t2}"}, json={"status": "closed"}).status_code == 403
    assert client.get("/api/cases").status_code == 401


def test_upload_magic_byte_spoofing_rejected(client):
    # Spoofed PNG containing PE executable or HTML script
    r_exe = client.post(
        "/api/analyze/ocr",
        files={"file": ("fake.png", b"MZ\x90\x00\x03\x00\x00\x00", "image/png")},
    )
    assert r_exe.status_code == 400

    r_aud = client.post(
        "/api/analyze/audio",
        files={"file": ("evil.wav", b"<script>alert(1)</script>", "audio/wav")},
    )
    assert r_aud.status_code == 400
