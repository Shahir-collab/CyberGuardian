"""Pydantic v2 request/response validation schemas for CyberGuardian AI."""

from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator


# --- Auth & Preferences ---
class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=60, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=160)
    password: str = Field(min_length=8, max_length=128)
    phone: Optional[str] = Field(default=None, max_length=20)
    is_anonymous: bool = False

    @field_validator("email")
    @classmethod
    def _validate_email(cls, v: str) -> str:
        if "@" not in v or "." not in v.split("@")[-1]:
            raise ValueError("Invalid email format")
        return v.strip().lower()


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=1, max_length=128)


class PreferenceUpdate(BaseModel):
    language: Optional[str] = Field(default=None, max_length=16)
    simple_mode: Optional[bool] = None
    read_aloud: Optional[bool] = None
    offline_mode_preferred: Optional[bool] = None
    consent_store_history: Optional[bool] = None
    consent_training_data: Optional[bool] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=365)
    region: Optional[str] = Field(default=None, max_length=64)


# --- Detection ---
class TextAnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=25000)
    source_type: str = Field(default="text", max_length=32)
    language_hint: Optional[str] = Field(default=None, max_length=16)
    store_content_consent: bool = False
    region: str = Field(default="India", max_length=64)


class WhatsAppAnalyzeRequest(BaseModel):
    raw_text: Optional[str] = Field(default=None, max_length=100000)
    messages: Optional[list[dict[str, Any]]] = None
    store_content_consent: bool = False


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    check_live_redirect: bool = False
    store_content_consent: bool = False


class QrDecodeTextRequest(BaseModel):
    qr_payload: str = Field(min_length=1, max_length=4096)


class ShareCheckRequest(BaseModel):
    text: Optional[str] = Field(default=None, max_length=25000)
    url: Optional[str] = Field(default=None, max_length=2048)
    qr_payload: Optional[str] = Field(default=None, max_length=4096)
    source_app: str = Field(default="android_share", max_length=64)


class FeedbackCreateRequest(BaseModel):
    scan_uid: Optional[str] = Field(default=None, max_length=40)
    predicted_label: str = Field(min_length=1, max_length=40)
    expected_label: str = Field(min_length=1, max_length=40)
    comment: Optional[str] = Field(default=None, max_length=1000)
    anonymized_excerpt: Optional[str] = Field(default=None, max_length=500)
    consent_for_training: bool = False


# --- Check Before You Pay (AF-03) ---
class CheckBeforeYouPayRequest(BaseModel):
    payee_upi: Optional[str] = Field(default=None, max_length=160)
    payee_phone: Optional[str] = Field(default=None, max_length=30)
    payee_domain_or_url: Optional[str] = Field(default=None, max_length=512)
    qr_payload: Optional[str] = Field(default=None, max_length=4096)
    amount_inr: Optional[float] = Field(default=None, ge=0)
    receiving_money_via_qr_or_pin: bool = False
    urgent_block_or_arrest_threat: bool = False
    upfront_job_loan_or_prize_fee: bool = False
    screen_sharing_active: bool = False
    unknown_caller_or_unverified: bool = False


# --- Reported Identifiers (AF-06) ---
class ReportIdentifierRequest(BaseModel):
    identifier_type: Literal["phone", "upi", "domain"]
    identifier_value: str = Field(min_length=3, max_length=255)
    category: str = Field(default="general_scam", max_length=64)
    description: Optional[str] = Field(default=None, max_length=1000)


class AppealIdentifierRequest(BaseModel):
    identifier_type: Literal["phone", "upi", "domain"]
    identifier_value: str = Field(min_length=3, max_length=255)
    appeal_reason: str = Field(min_length=10, max_length=1500)
    contact_email: Optional[str] = Field(default=None, max_length=160)


# --- Emergency, Support Chat, Reporting, Cases ---
class ScamChecklistCreateRequest(BaseModel):
    bank_code: str = Field(default="general", max_length=32)
    fraud_type: str = Field(default="upi_fraud", max_length=64)


class ScamChecklistStepUpdate(BaseModel):
    step_id: str = Field(min_length=1, max_length=64)
    completed: bool


class SupportChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=5000)
    session_id: Optional[str] = Field(default=None, max_length=64)
    threat_type: Optional[str] = Field(default=None, max_length=64)


class CaseCreateRequest(BaseModel):
    category: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=5, max_length=10000)
    suspect_info: Optional[str] = Field(default="", max_length=4000)
    financial_loss: float = Field(default=0.0, ge=0)
    transaction_id: Optional[str] = Field(default=None, max_length=120)
    bank_name: Optional[str] = Field(default=None, max_length=120)
    incident_datetime: Optional[str] = Field(default=None, max_length=64)


class CaseUpdateRequest(BaseModel):
    user_reference_number: Optional[str] = Field(default=None, max_length=120)
    action_note: Optional[str] = Field(default=None, max_length=500)
    status: Optional[str] = Field(default=None, max_length=32)


class ComplaintDraftRequest(BaseModel):
    case_id: Optional[str] = Field(default=None, max_length=32)
    category: str = Field(min_length=2, max_length=64)
    incident_datetime: str = Field(min_length=4, max_length=64)
    description: str = Field(min_length=10, max_length=10000)
    financial_loss: float = Field(default=0.0, ge=0)
    suspect_info: Optional[str] = Field(default="", max_length=4000)
    transaction_id: Optional[str] = Field(default="", max_length=120)
    evidence_list: list[str] = Field(default_factory=list)
    complainant_name: Optional[str] = Field(default="Anonymous", max_length=120)
    contact_number: Optional[str] = Field(default="Not provided", max_length=30)
    email_address: Optional[str] = Field(default="Not provided", max_length=160)
    address: Optional[str] = Field(default="Not provided", max_length=300)
    approved_by_user: bool = False


class TrustedContactCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    relationship_label: str = Field(default="Family", max_length=64)
    phone: str = Field(min_length=6, max_length=24)
    email: Optional[str] = Field(default=None, max_length=160)


class TrustedContactAlertRequest(BaseModel):
    contact_uid: str = Field(min_length=4, max_length=32)
    user_confirmed: bool
    incident_summary: str = Field(min_length=5, max_length=1000)


# --- Knowledge / Privacy / Admin ---
class QuizSubmitRequest(BaseModel):
    topic: str = Field(default="all", max_length=64)
    answers: dict[str, str]


class BreachCheckRequest(BaseModel):
    identifier: str = Field(min_length=3, max_length=160)
    identifier_type: Literal["email", "phone"] = "email"


class AdminCategoryCreate(BaseModel):
    slug: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_]+$")
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(min_length=5, max_length=1000)
    severity_weight: float = Field(default=1.0, ge=0.5, le=3.0)
    guidance: Optional[str] = None


class AdminFeedbackReview(BaseModel):
    review_status: Literal["approved", "rejected"]
    review_notes: Optional[str] = Field(default=None, max_length=500)


class AdminModerationUpdate(BaseModel):
    moderation_status: Literal["unverified", "under_review", "moderated_confirmed", "removed"]
    moderation_notes: Optional[str] = Field(default=None, max_length=500)


class AdminArticleCreate(BaseModel):
    slug: str = Field(min_length=3, max_length=100, pattern=r"^[a-z0-9-]+$")
    article_type: Literal["hygiene", "scam_library", "scam_of_the_day", "identity"]
    category: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(min_length=10, max_length=4000)
    how_it_operates: Optional[str] = None
    warning_signs: list[str] = Field(default_factory=list)
    prevention_steps: list[str] = Field(default_factory=list)
    is_verified: bool = True
    is_scam_of_the_day: bool = False
