"""AF-06: Reported Phone, UPI ID, and Domain Lookup (Unverified Community Reports with Moderation & Appeal Route)."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models_db import AuditLog, ReportedIdentifier, User
from app.schemas import AppealIdentifierRequest, ReportIdentifierRequest
from app.security import client_ip_hash, generate_id, get_optional_user

router = APIRouter(prefix="/api/lookup", tags=["Community Lookup (AF-06)"])


def _normalize(id_type: str, val: str) -> str:
    cleaned = (val or "").strip()
    if id_type == "phone":
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        return digits[-10:] if len(digits) >= 10 else digits
    if id_type == "domain":
        cleaned = cleaned.lower().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        return cleaned.lstrip("www.")
    return cleaned.lower()


@router.get("")
def lookup_identifier(
    identifier_type: str = Query(..., pattern="^(phone|upi|domain)$"),
    value: str = Query(..., min_length=3, max_length=255),
    db: Session = Depends(get_db),
):
    """Lookup reported phone numbers, UPI IDs, and domains — always labeled as unverified community reports."""
    norm = _normalize(identifier_type, value)
    rows = (
        db.query(ReportedIdentifier)
        .filter(
            ReportedIdentifier.identifier_type == identifier_type,
            ReportedIdentifier.identifier_value == norm,
            ReportedIdentifier.moderation_status != "removed",
        )
        .order_by(ReportedIdentifier.created_at.desc())
        .all()
    )
    total_reports = sum(r.report_count for r in rows)
    return {
        "identifier_type": identifier_type,
        "identifier_value": norm,
        "found": len(rows) > 0,
        "total_report_count": total_reports,
        "verification_status": "UNVERIFIED_COMMUNITY_REPORTS",
        "disclaimer": (
            "Entries below are unverified community reports submitted by users and are NOT official law-enforcement verdicts. "
            "If you believe a listing is inaccurate or maliciously filed, use the appeal route (/api/lookup/appeal)."
        ),
        "appeal_route": "/api/lookup/appeal",
        "records": [
            {
                "report_uid": r.report_uid,
                "category": r.category,
                "description": r.description,
                "report_count": r.report_count,
                "verification_label": r.verification_label,
                "moderation_status": r.moderation_status,
                "updated_at": r.updated_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.post("/report", status_code=201)
def report_identifier(
    payload: ReportIdentifierRequest,
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    norm = _normalize(payload.identifier_type, payload.identifier_value)
    if len(norm) < 3:
        raise HTTPException(status_code=400, detail="Normalized identifier is too short")

    existing = (
        db.query(ReportedIdentifier)
        .filter(
            ReportedIdentifier.identifier_type == payload.identifier_type,
            ReportedIdentifier.identifier_value == norm,
            ReportedIdentifier.category == payload.category,
            ReportedIdentifier.moderation_status != "removed",
        )
        .first()
    )
    if existing:
        existing.report_count += 1
        if payload.description and not existing.description:
            existing.description = payload.description
        db.commit()
        return {
            "success": True,
            "report_uid": existing.report_uid,
            "report_count": existing.report_count,
            "verification_label": existing.verification_label,
            "moderation_status": existing.moderation_status,
        }

    uid = generate_id("RPT")
    rec = ReportedIdentifier(
        report_uid=uid,
        identifier_type=payload.identifier_type,
        identifier_value=norm,
        category=payload.category,
        description=payload.description,
        reporter_user_id=user.id if user else None,
        verification_label="unverified_community_report",
        moderation_status="unverified",
    )
    db.add(rec)
    db.add(AuditLog(
        actor_user_id=user.id if user else None,
        action="identifier_reported",
        resource_type="reported_identifier",
        resource_id=uid,
        ip_hash=client_ip_hash(request),
    ))
    db.commit()
    return {
        "success": True,
        "report_uid": uid,
        "report_count": 1,
        "verification_label": rec.verification_label,
        "moderation_status": rec.moderation_status,
        "appeal_route": "/api/lookup/appeal",
    }


@router.post("/appeal")
def appeal_identifier(
    payload: AppealIdentifierRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """AF-06: Appeal route so legitimate owners/entities can challenge unverified community reports."""
    norm = _normalize(payload.identifier_type, payload.identifier_value)
    rows = (
        db.query(ReportedIdentifier)
        .filter(
            ReportedIdentifier.identifier_type == payload.identifier_type,
            ReportedIdentifier.identifier_value == norm,
            ReportedIdentifier.moderation_status != "removed",
        )
        .all()
    )
    if not rows:
        raise HTTPException(status_code=404, detail="No active report found for this identifier")

    now = datetime.now(timezone.utc)
    for row in rows:
        row.moderation_status = "appealed"
        row.appeal_reason = payload.appeal_reason
        row.appeal_contact = payload.contact_email
        row.appealed_at = now
    db.add(AuditLog(
        action="identifier_appealed",
        resource_type="reported_identifier",
        resource_id=norm,
        ip_hash=client_ip_hash(request),
    ))
    db.commit()
    return {
        "success": True,
        "identifier_type": payload.identifier_type,
        "identifier_value": norm,
        "moderation_status": "appealed",
        "message": "Appeal logged for moderator review.",
    }
