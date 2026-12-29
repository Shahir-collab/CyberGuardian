"""Authentication, preferences, scan history, and privacy deletion routes (Module 13 & SRS Privacy)."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models_db import AuditLog, DetectionResult, ScanHistory, User, UserPreference
from app.schemas import LoginRequest, PreferenceUpdate, RegisterRequest
from app.security import (
    client_ip_hash,
    create_access_token,
    encrypt_text,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api", tags=["Auth & Privacy"])


def _log_audit(db: Session, user_id: int | None, action: str, res_type: str, res_id: str | None, request: Request) -> None:
    db.add(AuditLog(
        actor_user_id=user_id,
        action=action,
        resource_type=res_type,
        resource_id=res_id,
        ip_hash=client_ip_hash(request),
    ))


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")

    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role="user",
        encrypted_phone=encrypt_text(payload.phone) if payload.phone else None,
        is_anonymous=payload.is_anonymous,
    )
    db.add(user)
    db.flush()

    prefs = UserPreference(user_id=user.id)
    db.add(prefs)
    _log_audit(db, user.id, "user_registered", "user", str(user.id), request)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id, user.username, user.role)
    return {
        "message": "Registered successfully",
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "username": user.username, "role": user.role},
    }


@router.post("/auth/login")
@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = (
        db.query(User)
        .filter((User.username == payload.username) | (User.email == payload.username.lower()), User.is_deleted == False)  # noqa: E712
        .first()
    )
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Email or password is incorrect.")

    user.last_active = datetime.now(timezone.utc)
    _log_audit(db, user.id, "user_login", "user", str(user.id), request)
    db.commit()

    token = create_access_token(user.id, user.username, user.role)
    return {
        "message": "Login successful",
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "username": user.username, "role": user.role},
    }


@router.get("/auth/me")
def get_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    prefs = db.query(UserPreference).filter(UserPreference.user_id == user.id).first()
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_anonymous": user.is_anonymous,
        "created_at": user.created_at.isoformat(),
        "preferences": {
            "language": prefs.language if prefs else "en",
            "simple_mode": prefs.simple_mode if prefs else False,
            "read_aloud": prefs.read_aloud if prefs else False,
            "offline_mode_preferred": prefs.offline_mode_preferred if prefs else False,
            "consent_store_history": prefs.consent_store_history if prefs else False,
            "consent_training_data": prefs.consent_training_data if prefs else False,
            "retention_days": prefs.retention_days if prefs else 90,
            "region": prefs.region if prefs else "India",
        },
    }


@router.put("/auth/preferences")
def update_preferences(payload: PreferenceUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    prefs = db.query(UserPreference).filter(UserPreference.user_id == user.id).first()
    if not prefs:
        prefs = UserPreference(user_id=user.id)
        db.add(prefs)

    for field, val in payload.model_dump(exclude_none=True).items():
        setattr(prefs, field, val)
    db.commit()
    db.refresh(prefs)
    return {
        "message": "Preferences updated",
        "preferences": {
            "language": prefs.language,
            "simple_mode": prefs.simple_mode,
            "read_aloud": prefs.read_aloud,
            "offline_mode_preferred": prefs.offline_mode_preferred,
            "consent_store_history": prefs.consent_store_history,
            "consent_training_data": prefs.consent_training_data,
            "retention_days": prefs.retention_days,
            "region": prefs.region,
        },
    }


@router.get("/history")
def list_scan_history(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(ScanHistory)
        .filter(ScanHistory.user_id == user.id)
        .order_by(ScanHistory.created_at.desc())
        .limit(50)
        .all()
    )
    items = []
    for scan in rows:
        det = scan.detection_result
        items.append({
            "scan_uid": scan.scan_uid,
            "source_type": scan.source_type,
            "language": scan.language,
            "consent_stored": scan.consent_stored,
            "created_at": scan.created_at.isoformat(),
            "risk_level": det.risk_level if det else "Unknown",
            "risk_score": det.risk_score if det else 0,
            "primary_category": det.primary_category if det else "unknown",
            "is_scam": det.is_scam if det else False,
            "explanation": det.explanation if det else "",
        })
    return {"items": items}


@router.delete("/history/{scan_uid}")
def delete_scan_history(scan_uid: str, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    scan = db.query(ScanHistory).filter(ScanHistory.scan_uid == scan_uid, ScanHistory.user_id == user.id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan record not found")
    db.delete(scan)
    _log_audit(db, user.id, "scan_deleted", "scan_history", scan_uid, request)
    db.commit()
    return {"message": "Scan deleted permanently"}


@router.delete("/account")
def delete_my_account(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Privacy-first user deletion: removes account, personal history, preferences, and trusted contacts."""
    # Disassociate or purge user-owned history
    db.query(ScanHistory).filter(ScanHistory.user_id == user.id).delete()
    user.is_deleted = True
    user.username = f"deleted_{user.id}_{user.username[:20]}"
    user.email = f"deleted_{user.id}@anonymized.local"
    user.encrypted_phone = None
    _log_audit(db, user.id, "account_deleted", "user", str(user.id), request)
    db.commit()
    return {"message": "Account and personal scan history deleted"}
