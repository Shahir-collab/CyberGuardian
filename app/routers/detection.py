"""AI Detection, OCR, URL, QR, WhatsApp, Voice/Video, Share-to-Check (AF-01), and Feedback (AF-05) routes."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.config import DEFAULT_RETENTION_DAYS, MAX_IMAGE_UPLOAD_BYTES, MAX_MEDIA_UPLOAD_BYTES
from app.database import get_db
from app.models_db import AuditLog, DetectionResult, ResultFeedback, ScanHistory, User
from app.schemas import (
    FeedbackCreateRequest,
    QrDecodeTextRequest,
    ShareCheckRequest,
    TextAnalyzeRequest,
    UrlAnalyzeRequest,
    WhatsAppAnalyzeRequest,
)
from app.security import client_ip_hash, detect_magic_mime, encrypt_text, generate_id, get_optional_user, sha256_hex
from app.services.media_analyzer import analyze_audio_upload, analyze_video_upload
from app.services.ocr_service import extract_text_from_screenshot
from app.services.qr_scanner import analyze_qr_payload, decode_qr_from_image_bytes
from app.services.scam_detector import analyze_text
from app.services.url_scanner import analyze_url
from app.services.whatsapp_parser import analyze_whatsapp_conversation

router = APIRouter(prefix="/api", tags=["Detection & Analysis"])

ALLOWED_IMAGE_MIMES = {"image/png", "image/jpeg", "image/webp", "image/gif", "image/bmp"}
ALLOWED_AUDIO_MIMES = {"audio/wav", "audio/mpeg", "audio/ogg", "audio/flac", "audio/mp4"}
ALLOWED_VIDEO_MIMES = {"video/mp4", "video/webm", "video/avi"}


def _persist_scan_and_result(
    db: Session,
    user: User | None,
    source_type: str,
    raw_content: str,
    analysis: dict,
    store_content_consent: bool = False,
    region: str = "India",
) -> str:
    scan_uid = generate_id("SCN")
    lang_code = "en"
    if isinstance(analysis.get("language"), dict):
        lang_code = str(analysis["language"].get("code", "en"))[:16]

    scan = ScanHistory(
        scan_uid=scan_uid,
        user_id=user.id if user else None,
        source_type=source_type,
        content_hash=sha256_hex(raw_content),
        encrypted_content=encrypt_text(raw_content[:20000]) if store_content_consent else None,
        language=lang_code,
        region=region,
        consent_stored=bool(store_content_consent),
        expires_at=datetime.now(timezone.utc) + timedelta(days=DEFAULT_RETENTION_DAYS),
    )
    db.add(scan)
    db.flush()

    det = DetectionResult(
        scan_id=scan.id,
        is_scam=bool(analysis.get("is_scam") or analysis.get("is_malicious") or analysis.get("is_suspicious")),
        risk_level=str(analysis.get("risk_level", "Low")),
        risk_score=int(analysis.get("risk_score", 0)),
        confidence=float(analysis.get("confidence", 0.5)),
        primary_category=str(analysis.get("primary_category", "general")),
        categories=analysis.get("categories", []),
        indicators=analysis.get("indicators", []),
        highlighted_phrases=analysis.get("highlighted_phrases", []),
        explanation=str(analysis.get("explanation", "")),
        recommended_actions=analysis.get("recommended_actions", []),
        needs_human_review=bool(analysis.get("needs_human_review", False)),
        crisis_triggered=bool(analysis.get("crisis_triggered", False)),
        screen_share_or_apk_warning=bool(analysis.get("screen_share_or_apk_warning", False)),
        model_version=str(analysis.get("model_version", "2.1.0")),
    )
    db.add(det)
    db.commit()
    return scan_uid


@router.post("/analyze/text")
def analyze_text_endpoint(
    payload: TextAnalyzeRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    analysis = analyze_text(
        payload.text,
        db=db,
        source_type=payload.source_type,
        language_hint=payload.language_hint,
    )
    scan_uid = _persist_scan_and_result(
        db, user, payload.source_type, payload.text, analysis,
        store_content_consent=payload.store_content_consent,
        region=payload.region,
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": analysis}


@router.post("/analyze/whatsapp")
def analyze_whatsapp_endpoint(
    payload: WhatsAppAnalyzeRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    if not payload.raw_text and not payload.messages:
        raise HTTPException(status_code=400, detail="Provide raw_text or messages")
    analysis = analyze_whatsapp_conversation(raw_text=payload.raw_text, messages=payload.messages, db=db)
    raw_repr = payload.raw_text or json.dumps(payload.messages)
    scan_uid = _persist_scan_and_result(
        db, user, "whatsapp", raw_repr,
        {**analysis, "primary_category": analysis["categories"][0] if analysis.get("categories") else "general", "confidence": max(0.55, analysis["risk_score"] / 100.0)},
        store_content_consent=payload.store_content_consent,
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": analysis}


@router.post("/analyze/whatsapp/upload")
async def analyze_whatsapp_file_endpoint(
    file: UploadFile = File(...),
    store_content_consent: bool = Form(False),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    raw_bytes = await file.read()
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Chat export file exceeds 5 MB limit")
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    analysis = analyze_whatsapp_conversation(raw_text=raw_text, db=db)
    scan_uid = _persist_scan_and_result(
        db, user, "whatsapp", raw_text,
        {**analysis, "primary_category": analysis["categories"][0] if analysis.get("categories") else "general", "confidence": max(0.55, analysis["risk_score"] / 100.0)},
        store_content_consent=store_content_consent,
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": analysis}


@router.post("/analyze/ocr")
async def analyze_ocr_endpoint(
    file: UploadFile = File(...),
    language: str = Form("en"),
    auto_analyze: bool = Form(True),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """SRS 3.2: Upload screenshot -> OpenCV + OCR -> return extracted text for user review (+ optional NLP)."""
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Empty file uploaded")
    if len(data) > MAX_IMAGE_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds 10 MB limit")

    mime = detect_magic_mime(data)
    if mime not in ALLOWED_IMAGE_MIMES:
        raise HTTPException(status_code=400, detail=f"Unsupported or unsafe image format ({mime})")

    ocr_res = extract_text_from_screenshot(data, lang=language)
    qr_analyses = [analyze_qr_payload(p, db=db) for p in ocr_res["qr_payloads_found"]]

    text_analysis = None
    scan_uid = None
    if auto_analyze and ocr_res["extracted_text"]:
        text_analysis = analyze_text(ocr_res["extracted_text"], db=db, source_type="screenshot_ocr", language_hint=language)
        scan_uid = _persist_scan_and_result(db, user, "screenshot_ocr", ocr_res["extracted_text"], text_analysis)

    return {
        "success": True,
        "scan_uid": scan_uid,
        "ocr": ocr_res,
        "qr_analyses": qr_analyses,
        "analysis": text_analysis,
    }


@router.post("/analyze/url")
def analyze_url_endpoint(
    payload: UrlAnalyzeRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    analysis = analyze_url(payload.url, db=db, check_live_redirect=payload.check_live_redirect)
    scan_uid = _persist_scan_and_result(
        db, user, "url", payload.url,
        {
            **analysis,
            "is_scam": analysis["is_malicious"],
            "primary_category": "phishing" if analysis["is_malicious"] else "url_check",
            "categories": ["phishing"] if analysis["is_malicious"] else [],
        },
        store_content_consent=payload.store_content_consent,
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": analysis}


@router.post("/analyze/qr")
async def analyze_qr_image_endpoint(
    file: UploadFile = File(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Empty file uploaded")
    if len(data) > MAX_IMAGE_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds 10 MB limit")
    mime = detect_magic_mime(data)
    if mime not in ALLOWED_IMAGE_MIMES:
        raise HTTPException(status_code=400, detail=f"Unsupported or unsafe image format ({mime})")

    payloads = decode_qr_from_image_bytes(data)
    if not payloads:
        return {
            "success": True,
            "qr_found": False,
            "message": "No readable QR code detected in the uploaded image.",
            "payment_warning": "Never scan unknown QR codes to receive money.",
            "results": [],
        }

    results = [analyze_qr_payload(p, db=db) for p in payloads]
    primary = results[0]
    scan_uid = _persist_scan_and_result(
        db, user, "qr", payloads[0],
        {
            **primary,
            "is_scam": primary.get("is_suspicious", False),
            "primary_category": "qr_code_scam" if primary.get("is_suspicious") else "qr_check",
            "categories": ["qr_code_scam"] if primary.get("is_suspicious") else [],
            "confidence": 0.85,
        },
    )
    return {"success": True, "qr_found": True, "scan_uid": scan_uid, "results": results}


@router.post("/analyze/qr-payload")
def analyze_qr_payload_endpoint(
    payload: QrDecodeTextRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    res = analyze_qr_payload(payload.qr_payload, db=db)
    scan_uid = _persist_scan_and_result(
        db, user, "qr", payload.qr_payload,
        {
            **res,
            "is_scam": res.get("is_suspicious", False),
            "primary_category": "qr_code_scam" if res.get("is_suspicious") else "qr_check",
            "categories": ["qr_code_scam"] if res.get("is_suspicious") else [],
            "confidence": 0.85,
        },
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": res}


@router.post("/analyze/audio")
async def analyze_audio_endpoint(
    file: UploadFile = File(...),
    transcript: Optional[str] = Form(None),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Empty audio upload")
    if len(data) > MAX_MEDIA_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Audio exceeds 25 MB limit")
    mime = detect_magic_mime(data)
    if mime not in ALLOWED_AUDIO_MIMES:
        raise HTTPException(status_code=400, detail=f"Unsupported audio format ({mime})")

    res = analyze_audio_upload(data, mime, transcript_hint=transcript, db=db)
    scan_uid = _persist_scan_and_result(
        db, user, "audio", transcript or sha256_hex(data),
        {
            "is_scam": bool(res["text_analysis"] and res["text_analysis"]["is_scam"]),
            "risk_level": res["risk_level"],
            "risk_score": res["risk_score"],
            "confidence": res["text_analysis"]["confidence"] if res["text_analysis"] else 0.5,
            "primary_category": res["text_analysis"]["primary_category"] if res["text_analysis"] else "voice_screening",
            "categories": res["text_analysis"]["categories"] if res["text_analysis"] else [],
            "indicators": res["text_analysis"]["indicators"] if res["text_analysis"] else [],
            "explanation": res["text_analysis"]["explanation"] if res["text_analysis"] else res["uncertainty_notice"],
            "recommended_actions": res["text_analysis"]["recommended_actions"] if res["text_analysis"] else [],
        },
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": res}


@router.post("/analyze/video")
async def analyze_video_endpoint(
    file: UploadFile = File(...),
    transcript: Optional[str] = Form(None),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Empty video upload")
    if len(data) > MAX_MEDIA_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Video exceeds 25 MB limit")
    mime = detect_magic_mime(data)
    if mime not in ALLOWED_VIDEO_MIMES:
        raise HTTPException(status_code=400, detail=f"Unsupported video format ({mime})")

    res = analyze_video_upload(data, mime, transcript_hint=transcript, db=db)
    scan_uid = _persist_scan_and_result(
        db, user, "video", transcript or sha256_hex(data),
        {
            "is_scam": res["risk_level"] in ("High", "Critical"),
            "risk_level": res["risk_level"],
            "risk_score": res["risk_score"],
            "confidence": 0.5,
            "primary_category": "video_screening",
            "categories": [],
            "indicators": res["indicators"],
            "explanation": res["uncertainty_disclaimer"],
            "recommended_actions": ["Verify caller identity through an independent known number; never treat automated video scores as proof."],
            "needs_human_review": True,
        },
    )
    return {"success": True, "scan_uid": scan_uid, "analysis": res}


@router.post("/share-check")
def share_to_check_endpoint(
    payload: ShareCheckRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """AF-01: Share-to-Check unified endpoint for Android share menu, Web Share Target, and Browser Extension."""
    results: dict = {"source_app": payload.source_app}
    if payload.qr_payload:
        results["qr_analysis"] = analyze_qr_payload(payload.qr_payload, db=db)
    if payload.url:
        results["url_analysis"] = analyze_url(payload.url, db=db)
    if payload.text:
        results["text_analysis"] = analyze_text(payload.text, db=db, source_type="share")

    if not any(k in results for k in ("qr_analysis", "url_analysis", "text_analysis")):
        raise HTTPException(status_code=400, detail="Provide at least one of text, url, or qr_payload")

    combined_content = payload.text or payload.url or payload.qr_payload or ""
    primary_block = results.get("text_analysis") or results.get("url_analysis") or results.get("qr_analysis")
    scan_uid = _persist_scan_and_result(
        db, user, "share", combined_content,
        {
            "is_scam": bool(primary_block.get("is_scam") or primary_block.get("is_malicious") or primary_block.get("is_suspicious")),
            "risk_level": primary_block.get("risk_level", "Low"),
            "risk_score": primary_block.get("risk_score", 0),
            "confidence": primary_block.get("confidence", 0.7),
            "primary_category": primary_block.get("primary_category", "share_check"),
            "categories": primary_block.get("categories", []),
            "indicators": primary_block.get("indicators", []),
            "highlighted_phrases": primary_block.get("highlighted_phrases", []),
            "explanation": primary_block.get("explanation", ""),
            "recommended_actions": primary_block.get("recommended_actions", []),
            "crisis_triggered": primary_block.get("crisis_triggered", False),
            "screen_share_or_apk_warning": primary_block.get("screen_share_or_apk_warning", False),
        },
    )
    results["scan_uid"] = scan_uid
    return {"success": True, **results}


@router.post("/feedback", status_code=201)
def submit_feedback(
    payload: FeedbackCreateRequest,
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    """AF-05: Users mark a detection result wrong -> enters human review queue (never auto-trained without consent & review)."""
    fb_uid = generate_id("FDB")
    fb = ResultFeedback(
        feedback_uid=fb_uid,
        scan_uid=payload.scan_uid,
        user_id=user.id if user else None,
        predicted_label=payload.predicted_label,
        expected_label=payload.expected_label,
        comment=payload.comment,
        anonymized_excerpt=payload.anonymized_excerpt if payload.consent_for_training else None,
        consent_for_training=payload.consent_for_training,
        review_status="pending_review",
    )
    db.add(fb)
    db.add(AuditLog(
        actor_user_id=user.id if user else None,
        action="result_feedback_submitted",
        resource_type="result_feedback",
        resource_id=fb_uid,
        ip_hash=client_ip_hash(request),
    ))
    db.commit()
    return {
        "success": True,
        "feedback_uid": fb_uid,
        "review_status": "pending_review",
        "message": "Thank you. Your report has been queued for human review and will not become training data without consent, anonymization, and reviewer approval.",
    }
