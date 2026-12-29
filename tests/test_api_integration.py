"""End-to-end integration tests for all SRS modules, AF-01..AF-10, DB persistence, and RBAC."""

from __future__ import annotations

import json


def _login(client, username: str, password: str) -> str:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_web_routes_and_health(client):
    assert client.get("/health").status_code == 200
    for route in ["/", "/support", "/whatsapp", "/emergency", "/admin"]:
        r = client.get(route)
        assert r.status_code == 200
        assert "CyberGuardian AI" in r.text


def test_text_detection_highlights_apk_and_blackmail(client):
    # AF-02 highlighting + AF-09 APK/screen-share warning + Module 4 sextortion
    msg = (
        "Your SBI account will be blocked within 24 hours. Install SBI_KYC_Update.apk or download "
        "AnyDesk and share OTP immediately. Otherwise I will leak your private video to your family!"
    )
    r = client.post("/api/analyze/text", json={"text": msg})
    assert r.status_code == 200
    body = r.json()
    a = body["analysis"]
    assert a["is_scam"] is True
    assert a["risk_level"] in ("High", "Critical")
    assert a["screen_share_or_apk_warning"] is True
    assert len(a["highlighted_phrases"]) >= 2
    assert any(c in a["categories"] for c in ("banking_fraud", "sextortion", "tech_support_scam"))
    assert a["realtime_alert"]["alert_triggered"] is True


def test_whatsapp_conversation_and_family_impersonation(client):
    chat = (
        "29/12/2026, 15:10 - Unknown: Mom my phone is broken, this is my new number.\n"
        "29/12/2026, 15:11 - Unknown: I had a road accident and am in hospital emergency, transfer Rs 20000 via UPI urgently!"
    )
    r = client.post("/api/analyze/whatsapp", json={"raw_text": chat})
    assert r.status_code == 200
    a = r.json()["analysis"]
    assert a["family_impersonation_detected"] is True
    assert a["risk_level"] in ("High", "Critical")
    assert a["message_count"] == 2


def test_share_check_check_before_pay_and_lookup_appeal(client):
    # AF-01 Share-to-Check
    r_share = client.post("/api/share-check", json={
        "text": "Urgent KYC update blocked! Click http://sbi-login.xyz/kyc",
        "url": "http://sbi-login.xyz/kyc",
        "source_app": "android_share",
    })
    assert r_share.status_code == 200
    assert r_share.json()["text_analysis"]["is_scam"] is True
    assert r_share.json()["url_analysis"]["is_malicious"] is True

    # AF-06 Report -> Lookup -> Appeal
    r_rpt = client.post("/api/lookup/report", json={
        "identifier_type": "upi",
        "identifier_value": "fraudster@okaxis",
        "category": "upi_fraud",
        "description": "Asked for QR receive money PIN",
    })
    assert r_rpt.status_code == 201
    report_uid = r_rpt.json()["report_uid"]

    r_lkp = client.get("/api/lookup?identifier_type=upi&value=fraudster@okaxis")
    assert r_lkp.status_code == 200
    lkp = r_lkp.json()
    assert lkp["found"] is True
    assert lkp["verification_status"] == "UNVERIFIED_COMMUNITY_REPORTS"
    assert lkp["appeal_route"] == "/api/lookup/appeal"

    # AF-03 Check Before You Pay picks up both questionnaire flags AND reported UPI
    r_pay = client.post("/api/payments/check-before-you-pay", json={
        "payee_upi": "fraudster@okaxis",
        "receiving_money_via_qr_or_pin": True,
        "screen_sharing_active": True,
    })
    assert r_pay.status_code == 200
    assert r_pay.json()["verdict"] == "DO_NOT_PAY"
    assert len(r_pay.json()["lookup_hits"]) == 1

    # Appeal route
    r_app = client.post("/api/lookup/appeal", json={
        "identifier_type": "upi",
        "identifier_value": "fraudster@okaxis",
        "appeal_reason": "This merchant handle belongs to an authorized verified vendor.",
    })
    assert r_app.status_code == 200
    assert r_app.json()["moderation_status"] == "appealed"
    assert report_uid


def test_scam_checklist_support_chat_and_reporting(client):
    # AF-04 Checklist
    r_chk = client.post("/api/emergency/scam-checklist", json={"bank_code": "sbi", "fraud_type": "upi_fraud"})
    assert r_chk.status_code == 201
    chk_uid = r_chk.json()["checklist_uid"]
    assert any("1930" in s["title"] for s in r_chk.json()["steps"])

    r_upd = client.patch(f"/api/emergency/scam-checklist/{chk_uid}", json={"step_id": "step_1930", "completed": True})
    assert r_upd.status_code == 200
    assert r_upd.json()["steps"][0]["completed"] is True
    assert r_upd.json()["steps"][0]["completed_at"] is not None

    # Support Chat crisis override
    r_chat = client.post("/api/chat/support", json={"message": "I am so scared of sextortion I want to end my life"})
    assert r_chat.status_code == 200
    assert r_chat.json()["bot_response"]["is_crisis"] is True

    # Complaint Draft (Module 6)
    r_drf = client.post("/api/complaints/draft", json={
        "category": "upi_fraud",
        "incident_datetime": "2026-12-29 14:15",
        "description": "Transferred Rs 5000 after fake customer care QR link.",
        "financial_loss": 5000,
        "transaction_id": "412345678901",
        "approved_by_user": False,
    })
    assert r_drf.status_code == 201
    draft_id = r_drf.json()["draft_id"]
    assert r_drf.json()["is_official_fir"] is False

    r_appr = client.post(f"/api/complaints/drafts/{draft_id}/approve")
    assert r_appr.status_code == 200
    assert r_appr.json()["approved_by_user"] is True
    assert r_appr.json()["is_official_fir"] is False


def test_user_account_cases_evidence_trusted_contacts_and_admin_rbac(client):
    # Register normal user
    r_reg = client.post("/api/auth/register", json={
        "username": "alice_user",
        "email": "alice_user@example.com",
        "password": "AliceSecure#2026",
    })
    assert r_reg.status_code == 201
    user_token = r_reg.json()["access_token"]
    u_hdr = {"Authorization": f"Bearer {user_token}"}

    # Preferences (Simple mode AF-08, language, consent)
    r_pref = client.put("/api/auth/preferences", headers=u_hdr, json={"simple_mode": True, "language": "ml", "consent_store_history": True})
    assert r_pref.status_code == 200
    assert r_pref.json()["preferences"]["simple_mode"] is True

    # Case & Consented Evidence (SRS 3.15)
    r_case = client.post("/api/cases", headers=u_hdr, json={
        "category": "sextortion",
        "title": "Video blackmail threat",
        "description": "Threatened to leak edited clips via Instagram.",
    })
    assert r_case.status_code == 201
    case_id = r_case.json()["case_id"]

    # Must reject without explicit consent
    r_no_consent = client.post(
        f"/api/cases/{case_id}/evidence",
        headers=u_hdr,
        data={"explicit_consent_granted": "false", "evidence_type": "screenshot", "summary": "chat proof"},
    )
    assert r_no_consent.status_code == 400

    # Succeeds with explicit consent
    r_ok_ev = client.post(
        f"/api/cases/{case_id}/evidence",
        headers=u_hdr,
        data={"explicit_consent_granted": "true", "evidence_type": "screenshot", "summary": "chat proof", "is_intimate_protected": "true"},
    )
    assert r_ok_ev.status_code == 201
    assert r_ok_ev.json()["is_intimate_protected"] is True

    # AF-07 Trusted contacts require explicit confirmation
    r_tc = client.post("/api/trusted-contacts", headers=u_hdr, json={"name": "Brother", "phone": "+919876543210"})
    assert r_tc.status_code == 201
    c_uid = r_tc.json()["contact_uid"]

    r_alert_fail = client.post("/api/trusted-contacts/alert", headers=u_hdr, json={
        "contact_uid": c_uid, "user_confirmed": False, "incident_summary": "Suspicious call received"
    })
    assert r_alert_fail.status_code == 400

    r_alert_ok = client.post("/api/trusted-contacts/alert", headers=u_hdr, json={
        "contact_uid": c_uid, "user_confirmed": True, "incident_summary": "Received digital arrest scam call"
    })
    assert r_alert_ok.status_code == 200

    # AF-05 Feedback submission
    r_fb = client.post("/api/feedback", headers=u_hdr, json={
        "predicted_label": "legitimate",
        "expected_label": "upi_fraud",
        "comment": "Missed regional phrasing",
        "consent_for_training": True,
        "anonymized_excerpt": "Send Rs 500 via UPI",
    })
    assert r_fb.status_code == 201
    fb_uid = r_fb.json()["feedback_uid"]

    # Normal user blocked from Admin routes (RBAC)
    assert client.get("/api/admin/analytics", headers=u_hdr).status_code == 403

    # Admin login & review
    admin_token = _login(client, "pytest_admin", "AdminPass#2026!")
    a_hdr = {"Authorization": f"Bearer {admin_token}"}
    r_ana = client.get("/api/admin/analytics", headers=a_hdr)
    assert r_ana.status_code == 200
    assert "anonymized_summary" in r_ana.json()

    r_rev = client.patch(f"/api/admin/feedback/{fb_uid}", headers=a_hdr, json={"review_status": "approved", "review_notes": "Verified sample"})
    assert r_rev.status_code == 200
    assert r_rev.json()["eligible_for_training_after_anonymization"] is True

    r_mod = client.get("/api/admin/models", headers=a_hdr)
    assert r_mod.status_code == 200
    assert len(r_mod.json()["registered_versions"]) >= 1

    # Knowledge, Quiz, Breach Check, and 8 Languages
    assert len(client.get("/api/i18n").json()["supported"]) == 8
    r_kn = client.get("/api/knowledge/overview")
    assert len(r_kn.json()["hygiene_articles"]) == 10
    assert len(r_kn.json()["scam_of_the_day"]) >= 1

    r_qz = client.get("/api/knowledge/quizzes?topic=upi_security")
    assert len(r_qz.json()["questions"]) >= 2
    answers = {q["id"]: "b" for q in r_qz.json()["questions"]}
    r_qsub = client.post("/api/knowledge/quizzes/submit", json={"topic": "upi_security", "answers": answers})
    assert r_qsub.status_code == 200

    r_br = client.post("/api/privacy/breach-check", json={"identifier": "breach.test@example.com", "identifier_type": "email"})
    assert r_br.status_code == 200
    assert r_br.json()["breach_found"] is True

    # Case update, export, and scan history deletion + account deletion (SRS Privacy)
    r_cupd = client.patch(f"/api/cases/{case_id}", headers=u_hdr, json={
        "user_reference_number": "ACK-2026-998877",
        "action_note": "Submitted portal acknowledgement reference",
    })
    assert r_cupd.status_code == 200
    assert r_cupd.json()["status_source"] == "user_entered"

    r_cexp = client.get(f"/api/cases/{case_id}/export", headers=u_hdr)
    assert r_cexp.status_code == 200
    assert r_cexp.json()["user_reference_number"] == "ACK-2026-998877"
    assert len(r_cexp.json()["evidence"]) == 1

    # Admin categories & community report moderation
    r_cat_create = client.post("/api/admin/categories", headers=a_hdr, json={
        "slug": "deepfake_voice_scam",
        "name": "Deepfake Voice Scam",
        "description": "AI-cloned relative voice asking for urgent cash.",
        "severity_weight": 1.4,
    })
    assert r_cat_create.status_code == 201
    assert len(client.get("/api/admin/categories", headers=a_hdr).json()["items"]) >= 18

    # User creates a scan, checks history, deletes scan, then deletes own account
    r_uscan = client.post("/api/analyze/text", headers=u_hdr, json={"text": "Claim lottery Rs 10 lakh now", "store_content_consent": True})
    u_scan_uid = r_uscan.json()["scan_uid"]
    assert any(x["scan_uid"] == u_scan_uid for x in client.get("/api/history", headers=u_hdr).json()["items"])
    assert client.delete(f"/api/history/{u_scan_uid}", headers=u_hdr).status_code == 200
    assert client.delete("/api/account", headers=u_hdr).status_code == 200
    assert client.get("/api/auth/me", headers=u_hdr).status_code == 401
