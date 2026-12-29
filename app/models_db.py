"""All 17 SRS Section 8.1 database tables plus supporting case/audit models."""

from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# 1. Users
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    email = Column(String(160), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(20), default="user", nullable=False)  # user | admin
    encrypted_phone = Column(Text, nullable=True)
    is_anonymous = Column(Boolean, default=False, nullable=False)
    is_deleted = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_active = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    preferences = relationship("UserPreference", back_populates="user", uselist=False, cascade="all, delete-orphan")


# 2. UserPreferences
class UserPreference(Base):
    __tablename__ = "user_preferences"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    language = Column(String(16), default="en", nullable=False)
    simple_mode = Column(Boolean, default=False, nullable=False)  # AF-08 elderly accessibility
    read_aloud = Column(Boolean, default=False, nullable=False)
    offline_mode_preferred = Column(Boolean, default=False, nullable=False)  # AF-10
    consent_store_history = Column(Boolean, default=False, nullable=False)
    consent_training_data = Column(Boolean, default=False, nullable=False)  # SRS 3.36
    retention_days = Column(Integer, default=90, nullable=False)
    region = Column(String(64), default="India", nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="preferences")


# 3. ScanHistory
class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    scan_uid = Column(String(40), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    source_type = Column(String(32), nullable=False)  # text | screenshot_ocr | url | qr | whatsapp | audio | video | share
    content_hash = Column(String(64), nullable=False, index=True)
    encrypted_content = Column(Text, nullable=True)  # Stored ONLY if user consented or optional history enabled
    language = Column(String(16), default="en", nullable=False)
    region = Column(String(64), default="India", nullable=False)
    consent_stored = Column(Boolean, default=False, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    detection_result = relationship("DetectionResult", back_populates="scan", uselist=False, cascade="all, delete-orphan")


# 4. ThreatCategories
class ThreatCategory(Base):
    __tablename__ = "threat_categories"

    id = Column(Integer, primary_key=True)
    slug = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=False)
    severity_weight = Column(Float, default=1.0, nullable=False)
    guidance = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 5. DetectionResults
class DetectionResult(Base):
    __tablename__ = "detection_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_history.id", ondelete="CASCADE"), unique=True, nullable=False)
    is_scam = Column(Boolean, default=False, nullable=False, index=True)
    risk_level = Column(String(20), nullable=False, index=True)  # Low | Medium | High | Critical
    risk_score = Column(Integer, nullable=False)
    confidence = Column(Float, nullable=False)
    primary_category = Column(String(64), nullable=False, index=True)
    categories = Column(JSON, default=list, nullable=False)  # Multi-label list
    indicators = Column(JSON, default=list, nullable=False)
    highlighted_phrases = Column(JSON, default=list, nullable=False)  # AF-02
    explanation = Column(Text, nullable=False)
    recommended_actions = Column(JSON, default=list, nullable=False)
    needs_human_review = Column(Boolean, default=False, nullable=False)  # SRS 16.3
    crisis_triggered = Column(Boolean, default=False, nullable=False)    # SRS 3.25
    screen_share_or_apk_warning = Column(Boolean, default=False, nullable=False)  # AF-09
    model_version = Column(String(40), default="2.1.0", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    scan = relationship("ScanHistory", back_populates="detection_result")


# 6. IncidentReports (Cases - Module 13)
class IncidentReport(Base):
    __tablename__ = "incident_reports"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(String(32), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    category = Column(String(64), nullable=False)
    title = Column(String(200), nullable=False)
    encrypted_description = Column(Text, nullable=False)
    encrypted_suspect_info = Column(Text, nullable=True)
    financial_loss = Column(Float, default=0.0, nullable=False)
    transaction_id = Column(String(120), nullable=True)
    bank_name = Column(String(120), nullable=True)
    incident_datetime = Column(String(64), nullable=True)
    status = Column(String(32), default="open", nullable=False)
    status_source = Column(String(32), default="user_entered", nullable=False)  # user_entered | verified_official
    user_reference_number = Column(String(120), nullable=True)
    action_log = Column(JSON, default=list, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


# 7. EvidenceMetadata (Consent-gated - SRS 3.15)
class EvidenceMetadata(Base):
    __tablename__ = "evidence_metadata"

    id = Column(Integer, primary_key=True, index=True)
    evidence_uid = Column(String(36), unique=True, nullable=False, index=True)
    case_id = Column(String(32), ForeignKey("incident_reports.case_id", ondelete="CASCADE"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    evidence_type = Column(String(40), nullable=False)  # screenshot | chat_export | phone | upi | url | transaction_id
    original_filename = Column(String(255), nullable=True)
    mime_type = Column(String(80), nullable=True)
    sha256_checksum = Column(String(64), nullable=False)
    encrypted_summary = Column(Text, nullable=False)
    stored_path = Column(String(500), nullable=True)
    explicit_consent_granted = Column(Boolean, default=False, nullable=False)
    is_intimate_protected = Column(Boolean, default=False, nullable=False)
    captured_timestamp = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 8. ComplaintDrafts (Module 6)
class ComplaintDraft(Base):
    __tablename__ = "complaint_drafts"

    id = Column(Integer, primary_key=True, index=True)
    draft_id = Column(String(32), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    case_id = Column(String(32), ForeignKey("incident_reports.case_id", ondelete="SET NULL"), nullable=True)
    category = Column(String(64), nullable=False)
    incident_datetime = Column(String(64), nullable=False)
    financial_loss = Column(Float, default=0.0, nullable=False)
    transaction_id = Column(String(120), nullable=True)
    encrypted_payload = Column(Text, nullable=False)
    encrypted_fir_draft = Column(Text, nullable=False)
    evidence_list = Column(JSON, default=list, nullable=False)
    approved_by_user = Column(Boolean, default=False, nullable=False)
    portal_url = Column(String(255), default="https://cybercrime.gov.in/", nullable=False)
    is_official_fir = Column(Boolean, default=False, nullable=False)  # Never claims draft is a filed FIR (SRS 3.21)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 9. AwarenessArticles (Module 9)
class AwarenessArticle(Base):
    __tablename__ = "awareness_articles"

    id = Column(Integer, primary_key=True, index=True)
    slug = Column(String(100), unique=True, nullable=False, index=True)
    article_type = Column(String(32), nullable=False)  # hygiene | scam_library | scam_of_the_day | identity
    category = Column(String(64), nullable=False)
    title = Column(String(200), nullable=False)
    summary = Column(Text, nullable=False)
    how_it_operates = Column(Text, nullable=True)
    warning_signs = Column(JSON, default=list, nullable=False)
    case_study = Column(Text, nullable=True)
    prevention_steps = Column(JSON, default=list, nullable=False)
    reporting_guidance = Column(Text, nullable=True)
    is_verified = Column(Boolean, default=True, nullable=False)  # Verified before publication (SRS 3.31)
    is_scam_of_the_day = Column(Boolean, default=False, nullable=False)
    language = Column(String(16), default="en", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 10. QuizQuestions (Module 9)
class QuizQuestion(Base):
    __tablename__ = "quiz_questions"

    id = Column(Integer, primary_key=True, index=True)
    topic = Column(String(64), nullable=False, index=True)  # phishing, upi_security, blackmail, social_engineering, passwords, identity_theft, fake_officials
    question_text = Column(Text, nullable=False)
    options = Column(JSON, nullable=False)  # [{"key": "a", "text": "..."}, ...]
    correct_key = Column(String(8), nullable=False)
    explanation = Column(Text, nullable=False)
    difficulty = Column(String(20), default="medium", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)


# 11. QuizResults (Module 9)
class QuizResult(Base):
    __tablename__ = "quiz_results"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    topic = Column(String(64), default="all", nullable=False)
    score = Column(Integer, nullable=False)
    total_questions = Column(Integer, nullable=False)
    percentage = Column(Float, nullable=False)
    answers = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 12. AdminUsers (Module 12)
class AdminUser(Base):
    __tablename__ = "admin_users"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    permissions = Column(JSON, default=list, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    granted_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 13. ModelVersions (Module 11 & 12)
class ModelVersion(Base):
    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True, index=True)
    model_key = Column(String(64), nullable=False, index=True)  # e.g., sms_multilingual, phishing, job_scams, phiusiil_url
    version = Column(String(40), nullable=False)
    algorithm = Column(String(80), nullable=False)
    dataset_name = Column(String(120), nullable=False)
    metrics = Column(JSON, default=dict, nullable=False)  # accuracy, precision, recall, f1, fpr, fnr, confusion_matrix
    is_active = Column(Boolean, default=True, nullable=False)
    trained_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# 14. ThreatIntelligence (Module 12)
class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(32), nullable=False)  # pattern | keyword | domain | campaign
    indicator_value = Column(String(255), nullable=False, index=True)
    category = Column(String(64), nullable=False)
    severity = Column(String(20), default="High", nullable=False)
    region = Column(String(64), default="India", nullable=False)
    source = Column(String(64), default="internal_verified", nullable=False)
    description = Column(Text, nullable=True)
    hit_count = Column(Integer, default=1, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


# 15. ResultFeedback (AF-05: User marks result wrong -> Human Review)
class ResultFeedback(Base):
    __tablename__ = "result_feedback"

    id = Column(Integer, primary_key=True, index=True)
    feedback_uid = Column(String(32), unique=True, nullable=False, index=True)
    scan_uid = Column(String(40), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    predicted_label = Column(String(40), nullable=False)
    expected_label = Column(String(40), nullable=False)
    comment = Column(Text, nullable=True)
    anonymized_excerpt = Column(Text, nullable=True)
    consent_for_training = Column(Boolean, default=False, nullable=False)
    review_status = Column(String(32), default="pending_review", nullable=False)  # pending_review | approved | rejected
    reviewed_by_admin_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    review_notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)


# 16. ReportedIdentifiers (AF-06: Unverified community reports with moderation & appeal route)
class ReportedIdentifier(Base):
    __tablename__ = "reported_identifiers"

    id = Column(Integer, primary_key=True, index=True)
    report_uid = Column(String(32), unique=True, nullable=False, index=True)
    identifier_type = Column(String(20), nullable=False, index=True)  # phone | upi | domain
    identifier_value = Column(String(255), nullable=False, index=True)
    category = Column(String(64), default="general_scam", nullable=False)
    description = Column(Text, nullable=True)
    reporter_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    report_count = Column(Integer, default=1, nullable=False)
    verification_label = Column(String(64), default="unverified_community_report", nullable=False)
    moderation_status = Column(String(32), default="unverified", nullable=False)  # unverified | under_review | moderated_confirmed | appealed | removed
    appeal_reason = Column(Text, nullable=True)
    appeal_contact = Column(String(160), nullable=True)
    appealed_at = Column(DateTime(timezone=True), nullable=True)
    moderation_notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


# 17. TrustedContacts (AF-07: User-initiated emergency contact alert)
class TrustedContact(Base):
    __tablename__ = "trusted_contacts"

    id = Column(Integer, primary_key=True, index=True)
    contact_uid = Column(String(32), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    relationship_label = Column(String(64), default="Family", nullable=False)
    encrypted_phone = Column(Text, nullable=False)
    encrypted_email = Column(Text, nullable=True)
    last_alert_sent_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# Supporting table: Victim Support Chat Sessions (Module 7)
class ChatSession(Base):
    __tablename__ = "chat_sessions"

    id = Column(Integer, primary_key=True)
    session_id = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    chat_type = Column(String(32), default="support", nullable=False)
    encrypted_messages = Column(Text, nullable=False)
    crisis_detected = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


# Supporting table: Timestamped "I Have Been Scammed" Checklist (AF-04)
class ScamChecklist(Base):
    __tablename__ = "scam_checklists"

    id = Column(Integer, primary_key=True)
    checklist_uid = Column(String(32), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    bank_code = Column(String(32), default="general", nullable=False)
    fraud_type = Column(String(64), default="upi_fraud", nullable=False)
    steps = Column(JSON, default=list, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


# Supporting table: Privacy-safe Audit Log (Section 8.2)
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(80), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    ip_hash = Column(String(32), nullable=True)
    details = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
