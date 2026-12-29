"""Module 11 & 12: RBAC Administrative Dashboard, Anonymized Analytics, Feedback Review, Identifier Moderation, Models."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import MODELS_DIR
from app.database import get_db
from app.models_db import (
    AwarenessArticle,
    DetectionResult,
    IncidentReport,
    ModelVersion,
    ReportedIdentifier,
    ResultFeedback,
    ScanHistory,
    ThreatCategory,
    ThreatIntelligence,
    User,
)
from app.schemas import AdminArticleCreate, AdminCategoryCreate, AdminFeedbackReview, AdminModerationUpdate
from app.security import require_admin

router = APIRouter(prefix="/api/admin", tags=["Admin & Model Management (RBAC)"])


@router.get("/analytics")
def admin_anonymized_analytics(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """SRS 3.38: Strictly anonymized aggregate threat statistics — never exposes victims or private chats."""
    total_scans = db.query(func.count(ScanHistory.id)).scalar() or 0
    total_scams = db.query(func.count(DetectionResult.id)).filter(DetectionResult.is_scam == True).scalar() or 0  # noqa: E712
    needs_review = db.query(func.count(DetectionResult.id)).filter(DetectionResult.needs_human_review == True).scalar() or 0  # noqa: E712
    total_cases = db.query(func.count(IncidentReport.id)).scalar() or 0
    pending_feedback = db.query(func.count(ResultFeedback.id)).filter(ResultFeedback.review_status == "pending_review").scalar() or 0
    appealed_reports = db.query(func.count(ReportedIdentifier.id)).filter(ReportedIdentifier.moderation_status == "appealed").scalar() or 0

    det_rows = db.query(
        DetectionResult.risk_level,
        DetectionResult.primary_category,
        DetectionResult.indicators,
    ).all()
    severity_counts = Counter(r.risk_level for r in det_rows)
    category_counts = Counter(r.primary_category for r in det_rows)
    technique_counts: Counter[str] = Counter()
    for r in det_rows:
        for ind in (r.indicators or []):
            technique_counts[str(ind)] += 1

    scan_rows = db.query(ScanHistory.language, ScanHistory.region, ScanHistory.source_type, ScanHistory.created_at).all()
    language_counts = Counter(r.language for r in scan_rows)
    regional_counts = Counter(r.region for r in scan_rows)
    source_counts = Counter(r.source_type for r in scan_rows)
    daily_trend = Counter(r.created_at.strftime("%Y-%m-%d") for r in scan_rows)

    return {
        "anonymized_summary": {
            "total_scans": total_scans,
            "total_scams_detected": total_scams,
            "scam_rate_percent": round((total_scams / max(total_scans, 1)) * 100.0, 2),
            "uncertain_needs_human_review": needs_review,
            "total_incident_cases": total_cases,
            "pending_user_feedback": pending_feedback,
            "appealed_community_reports": appealed_reports,
        },
        "severity_distribution": dict(severity_counts),
        "category_distribution": dict(category_counts.most_common(20)),
        "impersonation_and_manipulation_techniques": dict(technique_counts.most_common(15)),
        "language_distribution": dict(language_counts),
        "privacy_safe_regional_trends": dict(regional_counts),
        "source_distribution": dict(source_counts),
        "daily_scan_trend": dict(sorted(daily_trend.items())),
        "privacy_guarantee": "Aggregated counts only; no victim identities or private message contents are exposed.",
    }


@router.get("/categories")
def admin_list_categories(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(ThreatCategory).all()
    return {
        "items": [
            {
                "slug": r.slug,
                "name": r.name,
                "description": r.description,
                "severity_weight": r.severity_weight,
                "is_active": r.is_active,
            }
            for r in rows
        ]
    }


@router.post("/categories", status_code=201)
def admin_create_category(payload: AdminCategoryCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.query(ThreatCategory).filter(ThreatCategory.slug == payload.slug).first():
        raise HTTPException(status_code=400, detail="Category slug already exists")
    cat = ThreatCategory(**payload.model_dump())
    db.add(cat)
    db.commit()
    return {"success": True, "slug": cat.slug}


@router.get("/feedback")
def admin_list_feedback(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(ResultFeedback).order_by(ResultFeedback.created_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "feedback_uid": r.feedback_uid,
                "scan_uid": r.scan_uid,
                "predicted_label": r.predicted_label,
                "expected_label": r.expected_label,
                "comment": r.comment,
                "anonymized_excerpt": r.anonymized_excerpt,
                "consent_for_training": r.consent_for_training,
                "review_status": r.review_status,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.patch("/feedback/{feedback_uid}")
def admin_review_feedback(
    feedback_uid: str,
    payload: AdminFeedbackReview,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    fb = db.query(ResultFeedback).filter(ResultFeedback.feedback_uid == feedback_uid).first()
    if not fb:
        raise HTTPException(status_code=404, detail="Feedback record not found")
    fb.review_status = payload.review_status
    fb.review_notes = payload.review_notes
    fb.reviewed_by_admin_id = admin.id
    fb.reviewed_at = datetime.now(timezone.utc)
    eligible_for_training = bool(fb.consent_for_training and payload.review_status == "approved")
    db.commit()
    return {
        "success": True,
        "feedback_uid": feedback_uid,
        "review_status": fb.review_status,
        "eligible_for_training_after_anonymization": eligible_for_training,
    }


@router.get("/reported-identifiers")
def admin_list_reported_identifiers(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(ReportedIdentifier).order_by(ReportedIdentifier.updated_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "report_uid": r.report_uid,
                "identifier_type": r.identifier_type,
                "identifier_value": r.identifier_value,
                "category": r.category,
                "report_count": r.report_count,
                "moderation_status": r.moderation_status,
                "appeal_reason": r.appeal_reason,
                "updated_at": r.updated_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.patch("/reported-identifiers/{report_uid}")
def admin_moderate_identifier(
    report_uid: str,
    payload: AdminModerationUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rec = db.query(ReportedIdentifier).filter(ReportedIdentifier.report_uid == report_uid).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Report not found")
    rec.moderation_status = payload.moderation_status
    rec.moderation_notes = payload.moderation_notes
    db.commit()
    return {"success": True, "report_uid": report_uid, "moderation_status": rec.moderation_status}


@router.get("/models")
def admin_list_models(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    versions = db.query(ModelVersion).order_by(ModelVersion.trained_at.desc()).all()
    eval_path = MODELS_DIR / "evaluation_report.json"
    eval_report = json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else {}
    return {
        "registered_versions": [
            {
                "model_key": v.model_key,
                "version": v.version,
                "algorithm": v.algorithm,
                "dataset_name": v.dataset_name,
                "metrics": v.metrics,
                "is_active": v.is_active,
                "trained_at": v.trained_at.isoformat(),
            }
            for v in versions
        ],
        "evaluation_report": eval_report,
    }


@router.post("/articles", status_code=201)
def admin_create_article(payload: AdminArticleCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.query(AwarenessArticle).filter(AwarenessArticle.slug == payload.slug).first():
        raise HTTPException(status_code=400, detail="Article slug already exists")
    art = AwarenessArticle(**payload.model_dump())
    db.add(art)
    db.commit()
    return {"success": True, "slug": art.slug, "is_verified": art.is_verified}
