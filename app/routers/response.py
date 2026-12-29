"""Emergency Response, Check Before You Pay (AF-03), I Have Been Scammed (AF-04), Cases, Evidence, Complaints/FIR, Support Chat, Trusted Contacts (AF-07)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.config import MAX_EVIDENCE_UPLOAD_BYTES, UPLOADS_DIR
from app.database import get_db
from app.knowledge_base import EMERGENCY_HELPLINES, INDIAN_BANKS_AND_PSP, OFFICIAL_PORTALS
from app.models_db import (
    AuditLog,
    ChatSession,
    ComplaintDraft,
    EvidenceMetadata,
    IncidentReport,
    ReportedIdentifier,
    ScamChecklist,
    TrustedContact,
    User,
)
from app.schemas import (
    CaseCreateRequest,
    CaseUpdateRequest,
    CheckBeforeYouPayRequest,
    ComplaintDraftRequest,
    ScamChecklistCreateRequest,
    ScamChecklistStepUpdate,
    SupportChatRequest,
    TrustedContactAlertRequest,
    TrustedContactCreate,
)
from app.security import (
    client_ip_hash,
    decrypt_text,
    detect_magic_mime,
    encrypt_text,
    generate_id,
    get_current_user,
    get_optional_user,
    sha256_hex,
)
from app.services.crisis_detector import generate_support_chat_response
from app.services.qr_scanner import analyze_qr_payload
from app.services.reporting_service import build_fir_and_portal_draft, build_scam_response_checklist
from app.services.url_scanner import analyze_url

router = APIRouter(prefix="/api", tags=["Response, Reporting & Cases"])


def _normalize_identifier(id_type: str, val: str) -> str:
    cleaned = (val or "").strip()
    if id_type == "phone":
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        return digits[-10:] if len(digits) >= 10 else digits
    if id_type == "domain":
        cleaned = cleaned.lower().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        return cleaned.lstrip("www.")
    return cleaned.lower()


# --- AF-03: Check Before You Pay ---
@router.post("/payments/check-before-you-pay")
def check_before_you_pay(payload: CheckBeforeYouPayRequest, db: Session = Depends(get_db)):
    """AF-03: Pre-payment risk questionnaire + QR/UPI/phone/domain reputation lookup."""
    score = 0
    warnings: list[str] = []

    if payload.receiving_money_via_qr_or_pin:
        score += 65
        warnings.append("STOP: You NEVER scan a QR code or enter your UPI PIN to RECEIVE money, refunds, or prizes.")
    if payload.urgent_block_or_arrest_threat:
        score += 55
        warnings.append("STOP: Legitimate banks, electricity boards, and police never demand immediate payment under block/arrest threats.")
    if payload.upfront_job_loan_or_prize_fee:
        score += 50
        warnings.append("STOP: Upfront processing, registration, or tax fees for jobs, loans, or prizes are classic scams.")
    if payload.screen_sharing_active:
        score += 60
        warnings.append("STOP IMMEDIATELY: Disconnect any screen-sharing app (AnyDesk/TeamViewer/RustDesk) before opening any UPI or bank app.")
    if payload.unknown_caller_or_unverified:
        score += 20
        warnings.append("Caller/payee identity is unverified. Confirm independently via official channels before sending money.")

    qr_analysis = analyze_qr_payload(payload.qr_payload, db=db) if payload.qr_payload else None
    if qr_analysis:
        score = max(score, qr_analysis.get("risk_score", 0))
        warnings.extend(qr_analysis.get("indicators", []))

    url_analysis = analyze_url(payload.payee_domain_or_url, db=db) if payload.payee_domain_or_url else None
    if url_analysis:
        score = max(score, url_analysis.get("risk_score", 0))
        warnings.extend(url_analysis.get("indicators", []))

    lookup_hits: list[dict] = []
    for id_type, raw_val in [("upi", payload.payee_upi), ("phone", payload.payee_phone), ("domain", payload.payee_domain_or_url)]:
        if not raw_val:
            continue
        norm = _normalize_identifier(id_type, raw_val)
        rows = (
            db.query(ReportedIdentifier)
            .filter(
                ReportedIdentifier.identifier_type == id_type,
                ReportedIdentifier.identifier_value == norm,
                ReportedIdentifier.moderation_status != "removed",
            )
            .all()
        )
        if rows:
            total = sum(r.report_count for r in rows)
            score = min(100, score + 35)
            warnings.append(f"Reported {id_type.upper()} '{norm}' found in unverified community reports ({total} report(s)).")
            lookup_hits.append({
                "identifier_type": id_type,
                "identifier_value": norm,
                "report_count": total,
                "verification_label": "unverified_community_report",
            })

    score = min(100, score)
    if score >= 70:
        verdict = "DO_NOT_PAY"
        risk_level = "Critical"
    elif score >= 45:
        verdict = "HIGH_CAUTION"
        risk_level = "High"
    elif score >= 20:
        verdict = "VERIFY_FIRST"
        risk_level = "Medium"
    else:
        verdict = "PROCEED_WITH_NORMAL_VERIFICATION"
        risk_level = "Low"

    return {
        "verdict": verdict,
        "risk_level": risk_level,
        "risk_score": score,
        "warnings": list(dict.fromkeys(warnings)) or ["No fraud indicators flagged, still verify the recipient's official name inside your UPI app before paying."],
        "lookup_hits": lookup_hits,
        "qr_analysis": qr_analysis,
        "url_analysis": url_analysis,
        "disclaimer": "Clean checks do not guarantee safety; never enter your UPI PIN unless you trust the recipient and intend to send money.",
    }


# --- Module 5 & 7: Emergency Resources & AF-04 "I Have Been Scammed" ---
@router.get("/emergency/resources")
def get_emergency_resources():
    return {
        "helplines": EMERGENCY_HELPLINES,
        "official_portals": OFFICIAL_PORTALS,
        "banks_and_psps": INDIAN_BANKS_AND_PSP,
        "bank_disclaimer": "CyberGuardian AI cannot reverse or freeze bank/UPI transactions directly without bank authorization.",
        "medical_disclaimer": "Mental health resources provide immediate support and are not a substitute for professional medical treatment.",
    }


@router.post("/emergency/scam-checklist", status_code=201)
def create_scam_checklist(
    payload: ScamChecklistCreateRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """AF-04: 'I have been scammed' single-screen workflow with bank, 1930, portal & timestamped checklist."""
    uid = generate_id("CHK")
    built = build_scam_response_checklist(payload.bank_code, payload.fraud_type)
    rec = ScamChecklist(
        checklist_uid=uid,
        user_id=user.id if user else None,
        bank_code=payload.bank_code,
        fraud_type=payload.fraud_type,
        steps=built["steps"],
    )
    db.add(rec)
    db.commit()
    return {
        "checklist_uid": uid,
        "helplines": [h for h in EMERGENCY_HELPLINES if h["id"] in ("1930", "112", "14416")],
        "portal_url": "https://cybercrime.gov.in/",
        **built,
    }


@router.patch("/emergency/scam-checklist/{checklist_uid}")
def update_scam_checklist_step(
    checklist_uid: str,
    payload: ScamChecklistStepUpdate,
    db: Session = Depends(get_db),
):
    rec = db.query(ScamChecklist).filter(ScamChecklist.checklist_uid == checklist_uid).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Checklist not found")
    updated_steps = []
    found = False
    now_iso = datetime.now(timezone.utc).isoformat()
    for step in rec.steps:
        s_copy = dict(step)
        if s_copy["id"] == payload.step_id:
            found = True
            s_copy["completed"] = payload.completed
            s_copy["completed_at"] = now_iso if payload.completed else None
        updated_steps.append(s_copy)
    if not found:
        raise HTTPException(status_code=404, detail="Step ID not found")
    rec.steps = updated_steps
    db.commit()
    return {"checklist_uid": rec.checklist_uid, "steps": rec.steps}


# --- Module 7: Support Chatbot ---
@router.post("/chat/support")
def chat_support(
    payload: SupportChatRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    session_id = payload.session_id
    if not session_id:
        session_id = generate_id("CHT")
        chat_session = ChatSession(
            session_id=session_id,
            user_id=user.id if user else None,
            chat_type="support",
            encrypted_messages=encrypt_text("[]"),
        )
        db.add(chat_session)
        history = []
    else:
        chat_session = db.query(ChatSession).filter(ChatSession.session_id == session_id).first()
        if not chat_session:
            raise HTTPException(status_code=404, detail="Chat session not found")
        history = json.loads(decrypt_text(chat_session.encrypted_messages) or "[]")

    history.append({"sender": "user", "message": payload.message, "timestamp": datetime.now(timezone.utc).isoformat()})
    bot_reply = generate_support_chat_response(payload.message, threat_type=payload.threat_type or "", history_count=len(history))
    history.append({"sender": "bot", "message": bot_reply["reply"], "is_crisis": bot_reply["is_crisis"], "timestamp": datetime.now(timezone.utc).isoformat()})

    chat_session.encrypted_messages = encrypt_text(json.dumps(history))
    chat_session.crisis_detected = bool(chat_session.crisis_detected or bot_reply["is_crisis"])
    db.commit()
    return {"success": True, "session_id": session_id, "bot_response": bot_reply, "message_count": len(history)}


# --- Module 13: Case Management & Consented Evidence Vault ---
@router.post("/cases", status_code=201)
def create_case(
    payload: CaseCreateRequest,
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    case_id = generate_id("CAS")
    now_iso = datetime.now(timezone.utc).isoformat()
    case = IncidentReport(
        case_id=case_id,
        user_id=user.id if user else None,
        category=payload.category,
        title=payload.title,
        encrypted_description=encrypt_text(payload.description),
        encrypted_suspect_info=encrypt_text(payload.suspect_info or ""),
        financial_loss=payload.financial_loss,
        transaction_id=payload.transaction_id,
        bank_name=payload.bank_name,
        incident_datetime=payload.incident_datetime or now_iso,
        status="open",
        status_source="user_entered",
        action_log=[{"timestamp": now_iso, "action": "Case record created by user"}],
    )
    db.add(case)
    db.add(AuditLog(actor_user_id=user.id if user else None, action="case_created", resource_type="incident_report", resource_id=case_id, ip_hash=client_ip_hash(request)))
    db.commit()
    return {"success": True, "case_id": case_id, "status": case.status, "status_source": case.status_source}


@router.get("/cases")
def list_cases(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(IncidentReport).filter(IncidentReport.user_id == user.id).order_by(IncidentReport.created_at.desc()).all()
    return {
        "items": [
            {
                "case_id": r.case_id,
                "category": r.category,
                "title": r.title,
                "financial_loss": r.financial_loss,
                "status": r.status,
                "status_source": r.status_source,
                "user_reference_number": r.user_reference_number,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/cases/{case_id}")
def get_case(case_id: str, user: User | None = Depends(get_optional_user), db: Session = Depends(get_db)):
    case = db.query(IncidentReport).filter(IncidentReport.case_id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if case.user_id is not None and (user is None or (user.id != case.user_id and user.role != "admin")):
        raise HTTPException(status_code=403, detail="Not authorized to access this case")
    ev_rows = db.query(EvidenceMetadata).filter(EvidenceMetadata.case_id == case_id).all()
    return {
        "case_id": case.case_id,
        "category": case.category,
        "title": case.title,
        "description": decrypt_text(case.encrypted_description),
        "suspect_info": decrypt_text(case.encrypted_suspect_info or ""),
        "financial_loss": case.financial_loss,
        "transaction_id": case.transaction_id,
        "bank_name": case.bank_name,
        "incident_datetime": case.incident_datetime,
        "status": case.status,
        "status_source": case.status_source,
        "status_disclaimer": "Official status is shown only when verified from an authorized official source; user-entered reference updates are marked 'user_entered'.",
        "user_reference_number": case.user_reference_number,
        "action_log": case.action_log,
        "evidence": [
            {
                "evidence_uid": e.evidence_uid,
                "evidence_type": e.evidence_type,
                "original_filename": e.original_filename,
                "sha256_checksum": e.sha256_checksum,
                "explicit_consent_granted": e.explicit_consent_granted,
                "is_intimate_protected": e.is_intimate_protected,
                "created_at": e.created_at.isoformat(),
            }
            for e in ev_rows
        ],
    }


@router.patch("/cases/{case_id}")
def update_case(
    case_id: str,
    payload: CaseUpdateRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    case = db.query(IncidentReport).filter(IncidentReport.case_id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if case.user_id is not None and (user is None or user.id != case.user_id):
        raise HTTPException(status_code=403, detail="Not authorized to modify this case")

    logs = list(case.action_log or [])
    now_iso = datetime.now(timezone.utc).isoformat()
    if payload.user_reference_number is not None:
        case.user_reference_number = payload.user_reference_number
        case.status_source = "user_entered"
        logs.append({"timestamp": now_iso, "action": f"User entered external reference: {payload.user_reference_number}"})
    if payload.status is not None:
        case.status = payload.status
        case.status_source = "user_entered"
        logs.append({"timestamp": now_iso, "action": f"Status updated to '{payload.status}' (user_entered)"})
    if payload.action_note:
        logs.append({"timestamp": now_iso, "action": payload.action_note})
    case.action_log = logs
    db.commit()
    return {"success": True, "case_id": case.case_id, "status": case.status, "status_source": case.status_source, "action_log": case.action_log}


@router.get("/cases/{case_id}/export")
def export_case(case_id: str, user: User | None = Depends(get_optional_user), db: Session = Depends(get_db)):
    case_data = get_case(case_id, user=user, db=db)
    case_data["exported_at"] = datetime.now(timezone.utc).isoformat()
    return case_data


@router.post("/cases/{case_id}/evidence", status_code=201)
async def upload_consented_evidence(
    case_id: str,
    explicit_consent_granted: bool = Form(...),
    evidence_type: str = Form("screenshot"),
    summary: str = Form(""),
    is_intimate_protected: bool = Form(False),
    file: Optional[UploadFile] = File(None),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """SRS 3.15: Explicit consent is mandatory before storing evidence; intimate content is never auto-distributed."""
    if not explicit_consent_granted:
        raise HTTPException(
            status_code=400,
            detail="Explicit user consent (explicit_consent_granted=true) is mandatory before storing any evidence.",
        )

    case = db.query(IncidentReport).filter(IncidentReport.case_id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if case.user_id is not None and (user is None or user.id != case.user_id):
        raise HTTPException(status_code=403, detail="Not authorized")

    ev_uid = generate_id("EVD")
    checksum = ""
    stored_path = None
    orig_name = None
    mime = None

    if file is not None:
        raw_bytes = await file.read()
        if len(raw_bytes) > MAX_EVIDENCE_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Evidence file exceeds 15 MB limit")
        mime = detect_magic_mime(raw_bytes)
        if mime == "application/octet-stream" and not (file.filename or "").lower().endswith((".txt", ".json")):
            raise HTTPException(status_code=400, detail="Unsupported evidence file type")
        checksum = sha256_hex(raw_bytes)
        orig_name = os.path.basename(file.filename or "evidence.bin")[:120]
        # Intimate media metadata is stored safely with strict protection; raw file saved encrypted or isolated
        safe_name = f"{ev_uid}_{sha256_hex(orig_name)[:8]}.enc"
        dest = UPLOADS_DIR / safe_name
        dest.write_bytes(encrypt_text(raw_bytes.hex()).encode("utf-8"))
        stored_path = str(dest)
    else:
        checksum = sha256_hex(summary or ev_uid)

    ev = EvidenceMetadata(
        evidence_uid=ev_uid,
        case_id=case_id,
        user_id=user.id if user else None,
        evidence_type=evidence_type,
        original_filename=orig_name,
        mime_type=mime,
        sha256_checksum=checksum,
        encrypted_summary=encrypt_text(summary or orig_name or evidence_type),
        stored_path=stored_path,
        explicit_consent_granted=True,
        is_intimate_protected=is_intimate_protected,
        captured_timestamp=datetime.now(timezone.utc).isoformat(),
    )
    db.add(ev)
    logs = list(case.action_log or [])
    logs.append({"timestamp": datetime.now(timezone.utc).isoformat(), "action": f"Consented evidence added ({ev_uid}, type={evidence_type})"})
    case.action_log = logs
    db.commit()

    return {
        "success": True,
        "evidence_uid": ev_uid,
        "sha256_checksum": checksum,
        "is_intimate_protected": is_intimate_protected,
        "distribution_policy": "Stored encrypted with explicit consent; intimate content is never automatically distributed.",
    }


# --- Module 6: Cybercrime Complaint & FIR Draft Assistant ---
@router.post("/complaints/draft", status_code=201)
@router.post("/complaint/create", status_code=201)
def create_complaint_draft(
    payload: ComplaintDraftRequest,
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    draft_id = generate_id("DRF")
    built = build_fir_and_portal_draft(
        draft_id=draft_id,
        category=payload.category,
        incident_datetime=payload.incident_datetime,
        description=payload.description,
        financial_loss=payload.financial_loss,
        suspect_info=payload.suspect_info or "",
        transaction_id=payload.transaction_id or "",
        evidence_list=payload.evidence_list,
        complainant_name=payload.complainant_name or "Anonymous",
        contact_number=payload.contact_number or "Not provided",
        email_address=payload.email_address or "Not provided",
        address=payload.address or "Not provided",
    )

    rec = ComplaintDraft(
        draft_id=draft_id,
        user_id=user.id if user else None,
        case_id=payload.case_id,
        category=payload.category,
        incident_datetime=payload.incident_datetime,
        financial_loss=payload.financial_loss,
        transaction_id=payload.transaction_id,
        encrypted_payload=encrypt_text(payload.model_dump_json()),
        encrypted_fir_draft=encrypt_text(built["draft_text"]),
        evidence_list=payload.evidence_list,
        approved_by_user=payload.approved_by_user,
        is_official_fir=False,
    )
    db.add(rec)
    db.add(AuditLog(actor_user_id=user.id if user else None, action="complaint_draft_created", resource_type="complaint_draft", resource_id=draft_id, ip_hash=client_ip_hash(request)))
    db.commit()

    return {
        "success": True,
        "draft_id": draft_id,
        "complaint_id": draft_id,
        "approved_by_user": rec.approved_by_user,
        "fir_template": built["draft_text"],
        **built,
    }


@router.post("/complaints/drafts/{draft_id}/approve")
def approve_complaint_draft(draft_id: str, db: Session = Depends(get_db)):
    rec = db.query(ComplaintDraft).filter(ComplaintDraft.draft_id == draft_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Complaint draft not found")
    rec.approved_by_user = True
    db.commit()
    return {
        "success": True,
        "draft_id": draft_id,
        "approved_by_user": True,
        "is_official_fir": False,
        "portal_url": rec.portal_url,
        "message": "Draft reviewed and approved by user. Copy the summary to submit on https://cybercrime.gov.in/ (this does not automatically file an official FIR).",
    }


@router.get("/complaints/drafts")
def list_complaint_drafts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(ComplaintDraft).filter(ComplaintDraft.user_id == user.id).order_by(ComplaintDraft.created_at.desc()).all()
    return {
        "items": [
            {
                "draft_id": r.draft_id,
                "category": r.category,
                "financial_loss": r.financial_loss,
                "approved_by_user": r.approved_by_user,
                "is_official_fir": False,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


# --- AF-07: Trusted Contacts & Explicit User-Chosen Alert ---
@router.post("/trusted-contacts", status_code=201)
def add_trusted_contact(
    payload: TrustedContactCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    uid = generate_id("CTC")
    tc = TrustedContact(
        contact_uid=uid,
        user_id=user.id,
        name=payload.name,
        relationship_label=payload.relationship_label,
        encrypted_phone=encrypt_text(payload.phone),
        encrypted_email=encrypt_text(payload.email) if payload.email else None,
    )
    db.add(tc)
    db.commit()
    return {"success": True, "contact_uid": uid, "name": tc.name, "relationship_label": tc.relationship_label}


@router.get("/trusted-contacts")
def list_trusted_contacts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(TrustedContact).filter(TrustedContact.user_id == user.id).all()
    return {
        "items": [
            {
                "contact_uid": r.contact_uid,
                "name": r.name,
                "relationship_label": r.relationship_label,
                "phone_masked": "******" + decrypt_text(r.encrypted_phone)[-4:],
                "last_alert_sent_at": r.last_alert_sent_at.isoformat() if r.last_alert_sent_at else None,
            }
            for r in rows
        ]
    }


@router.delete("/trusted-contacts/{contact_uid}")
def delete_trusted_contact(contact_uid: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tc = db.query(TrustedContact).filter(TrustedContact.contact_uid == contact_uid, TrustedContact.user_id == user.id).first()
    if not tc:
        raise HTTPException(status_code=404, detail="Trusted contact not found")
    db.delete(tc)
    db.commit()
    return {"message": "Trusted contact removed"}


@router.post("/trusted-contacts/alert")
def send_trusted_contact_alert(
    payload: TrustedContactAlertRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """AF-07: Alert is dispatched/prepared ONLY when user explicitly chooses and confirms."""
    if not payload.user_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Explicit user confirmation (user_confirmed=true) is required; CyberGuardian never sends automatic alerts.",
        )
    tc = db.query(TrustedContact).filter(TrustedContact.contact_uid == payload.contact_uid, TrustedContact.user_id == user.id).first()
    if not tc:
        raise HTTPException(status_code=404, detail="Trusted contact not found")

    now = datetime.now(timezone.utc)
    tc.last_alert_sent_at = now
    phone = decrypt_text(tc.encrypted_phone)
    alert_text = (
        f"Hi {tc.name}, this is {user.username}. I may be dealing with a cyber scam/emergency and need your help verifying: "
        f"{payload.incident_summary}. Please call me directly on my known number."
    )
    db.add(AuditLog(
        actor_user_id=user.id,
        action="trusted_contact_alert_chosen",
        resource_type="trusted_contact",
        resource_id=tc.contact_uid,
        ip_hash=client_ip_hash(request),
    ))
    db.commit()

    return {
        "success": True,
        "contact_name": tc.name,
        "alert_prepared_at": now.isoformat(),
        "alert_message": alert_text,
        "sms_uri": f"sms:{phone}?body={alert_text}",
        "privacy_note": "Alert prepared only upon your explicit confirmation.",
    }
