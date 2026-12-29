"""Database initialization and idempotent seeders for categories, awareness, quizzes, and model versions."""

from __future__ import annotations

import json
import os
from sqlalchemy.orm import Session

from app.config import MODELS_DIR
from app.database import Base, SessionLocal, engine
from app.knowledge_base import AWARENESS_ARTICLES_SEED, QUIZ_QUESTIONS_SEED, THREAT_CATEGORIES_SEED
from app.models_db import (
    AdminUser,
    AwarenessArticle,
    ModelVersion,
    QuizQuestion,
    ThreatCategory,
    ThreatIntelligence,
    User,
    UserPreference,
)
from app.security import hash_password


def ensure_admin_user(db: Session, username: str, email: str, password: str) -> User:
    """Idempotently create or promote an administrator account."""
    user = db.query(User).filter(User.username == username).first()
    if not user:
        user = User(
            username=username,
            email=email.lower(),
            password_hash=hash_password(password),
            role="admin",
        )
        db.add(user)
        db.flush()
        db.add(UserPreference(user_id=user.id))
    else:
        user.role = "admin"
    admin_row = db.query(AdminUser).filter(AdminUser.user_id == user.id).first()
    if not admin_row:
        db.add(AdminUser(user_id=user.id, permissions=["all"], is_active=True))
    db.commit()
    db.refresh(user)
    return user


def seed_initial_data(db: Session) -> None:
    """Seed SRS threat categories, awareness library, quiz questions, threat intel, and model metrics."""
    # 1. Threat Categories (SRS 3.3)
    existing_cats = {c.slug for c in db.query(ThreatCategory.slug).all()}
    for item in THREAT_CATEGORIES_SEED:
        if item["slug"] not in existing_cats:
            db.add(ThreatCategory(**item))

    # 2. Awareness Articles & Scam of the Day (SRS 3.29-3.31)
    existing_slugs = {a.slug for a in db.query(AwarenessArticle.slug).all()}
    for item in AWARENESS_ARTICLES_SEED:
        if item["slug"] not in existing_slugs:
            db.add(AwarenessArticle(**item))

    # 3. Quiz Questions (SRS 3.32)
    if db.query(QuizQuestion).count() == 0:
        for q in QUIZ_QUESTIONS_SEED:
            db.add(QuizQuestion(**q))

    # 4. Baseline Threat Intelligence entries
    if db.query(ThreatIntelligence).count() == 0:
        seed_intel = [
            {"indicator_type": "pattern", "indicator_value": "digital arrest skype cbi", "category": "police_impersonation", "severity": "Critical", "description": "Fake digital arrest video-call extortion campaign."},
            {"indicator_type": "pattern", "indicator_value": "scan qr code to receive money", "category": "qr_code_scam", "severity": "High", "description": "UPI QR code receive-money misconception trap."},
            {"indicator_type": "pattern", "indicator_value": "anydesk teamviewer kyc refund", "category": "tech_support_scam", "severity": "Critical", "description": "Remote screen-sharing takeover during fake bank/refund support."},
            {"indicator_type": "pattern", "indicator_value": "rto echallan apk whatsapp", "category": "authority_impersonation", "severity": "High", "description": "Malicious Android APK disguised as traffic challan or bank KYC."},
        ]
        for entry in seed_intel:
            db.add(ThreatIntelligence(**entry))

    # 5. ModelVersions from evaluation_report.json
    eval_path = MODELS_DIR / "evaluation_report.json"
    if eval_path.exists() and db.query(ModelVersion).count() == 0:
        try:
            report = json.loads(eval_path.read_text(encoding="utf-8"))
            for key, info in report.get("models", {}).items():
                best_alg = info.get("best_model", "ensemble")
                metrics = info
                if "candidates" in info and best_alg in info["candidates"]:
                    metrics = {
                        "best_candidate": best_alg,
                        "test": info["candidates"][best_alg].get("test", {}),
                        "validation": info["candidates"][best_alg].get("validation", {}),
                        "per_language_test": info.get("per_language_test", {}),
                    }
                db.add(ModelVersion(
                    model_key=key,
                    version="2.1.0",
                    algorithm=str(best_alg),
                    dataset_name=str(info.get("dataset", key)),
                    metrics=metrics,
                    is_active=True,
                ))
        except Exception:
            pass

    # Optional env-configured admin
    admin_pw = os.getenv("CYBERGUARDIAN_ADMIN_PASSWORD")
    if admin_pw:
        ensure_admin_user(
            db,
            username=os.getenv("CYBERGUARDIAN_ADMIN_USER", "cg_admin"),
            email=os.getenv("CYBERGUARDIAN_ADMIN_EMAIL", "admin@cyberguardian.local"),
            password=admin_pw,
        )

    db.commit()


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Initialize CyberGuardian AI database and optional admin user")
    parser.add_argument("--create-admin", action="store_true")
    parser.add_argument("--username", default="cg_admin")
    parser.add_argument("--email", default="admin@cyberguardian.local")
    parser.add_argument("--password", default=None)
    args = parser.parse_args()

    init_db()
    if args.create_admin:
        pw = args.password or os.getenv("CYBERGUARDIAN_ADMIN_PASSWORD")
        if not pw:
            raise SystemExit("Provide --password or CYBERGUARDIAN_ADMIN_PASSWORD")
        with SessionLocal() as session:
            u = ensure_admin_user(session, args.username, args.email, pw)
            print(f"Admin ready: {u.username} (id={u.id})")
