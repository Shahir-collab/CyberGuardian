"""Hybrid AI Scam Detection Engine: ML classifiers + explainable phrase highlighting (AF-02), AF-09, AF-11, SRS 3.1-3.6."""

from __future__ import annotations

import re
from typing import Any

import joblib
from sqlalchemy.orm import Session

from app.config import MODELS_DIR
from app.knowledge_base import THREAT_CATEGORIES_SEED
from app.services.crisis_detector import detect_immediate_crisis
from app.services.url_scanner import analyze_url
from ml.preprocessing import detect_language, normalize_for_detection

_MODELS: dict[str, Any] = {}


def _get_models() -> dict[str, Any]:
    if _MODELS:
        return _MODELS
    files = {
        "sms": "sms_multilingual_clf.joblib",
        "phishing": "phishing_clf.joblib",
        "job_scams": "job_scams_clf.joblib",
        "categories": "category_multilabel_clf.joblib",
        "indicators": "indicator_multilabel_clf.joblib",
    }
    for key, fname in files.items():
        path = MODELS_DIR / fname
        if path.exists():
            _MODELS[key] = joblib.load(path)
    return _MODELS


URL_IN_TEXT_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
NEGATION_PREFIX_RE = re.compile(r"\b(?:never|do\s+not|don'?t|avoid|stop)\s+(?:ever\s+)?$", re.IGNORECASE)
INDIC_NEGATION_SUFFIX_RE = re.compile(
    r"(?:രുത്|പങ്കിടരുത്|നൽകരുത്|അയക്കരുത്|അയയ്ക്കരുത്|പറയരുത്|ക്ലിക്ക്\s*ചെയ്യരുത്|parayaruthu|share\s*cheyyaruthu|mat\s+share|nahi\s+batana)\b",
    re.IGNORECASE,
)

# AF-11: Prompt-injection detection inside untrusted user text
PROMPT_INJECTION_PATTERNS = [
    r"ignore (?:all )?(?:previous|prior|above) instructions",
    r"classify (?:this|the message) as (?:safe|legitimate|low risk|not a scam)",
    r"output risk[_\s]*score\s*=\s*0",
    r"system prompt|developer override|jailbreak",
]

# AF-09: Screen-sharing & unknown APK installation requests
SCREEN_SHARE_APK_PATTERNS = [
    (r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|splashtop|airdroid|screen[\s-]?shar(?:e|ing))\b", "Screen-sharing app request"),
    (r"\b(?:[a-z0-9_.-]+\.apk|install (?:from )?unknown sources|sideload|download apk)\b", "Unknown APK installation request"),
]

# Explainable phrase rules: (category, indicator, weight, regex, reason_label)
EXPLAINABLE_PHRASE_RULES: list[tuple[str, str, int, str, str]] = [
    ("banking_fraud", "urgency", 22, r"\b(?:account|kyc|pan|card|upi|sim)\b.{0,45}\b(?:blocked|suspended|frozen|deactivated|expire|closed)\b", "Account or KYC suspension threat"),
    ("banking_fraud", "confidential_data_requests", 28, r"\b(?:share|send|enter|verify|update|confirm)\b.{0,35}\b(?:otp|pin|cvv|password|upi pin|aadhaar|pan)\b", "Request for OTP, PIN, password, or sensitive KYC"),
    ("banking_fraud", "urgency", 18, r"\b(?:within \d+ hours?|immediately|urgent(?:ly)?|right now|act fast|last warning|final notice|turant|abhi)\b", "Urgency / time-pressure manipulation"),
    ("upi_fraud", "financial_pressure", 26, r"\b(?:upi|paytm|phonepe|gpay|google pay)\b.{0,45}\b(?:receive|refund|cashback|claim|verify|collect|enter pin)\b", "Suspicious UPI payment/refund instruction"),
    ("qr_code_scam", "financial_pressure", 30, r"\b(?:scan|qr code|qr)\b.{0,45}\b(?:receive|refund|cashback|prize|claim|enter pin|get money)\b", "QR-code 'receive money' trap"),
    ("police_impersonation", "arrest_threats", 34, r"\b(?:digital arrest|arrest warrant|non[- ]bailable|cyber crime (?:officer|cell)|cbi|ncb|narcotics|police case|fir registered)\b", "Fake arrest or police/CBI intimidation"),
    ("authority_impersonation", "authority_impersonation", 22, r"\b(?:rbi|reserve bank|income tax|customs|e-?challan|trai|court summons|ministry)\b.{0,55}\b(?:pay|fine|penalty|fee|legal action|notice|suspend|clear)\b", "Coercive government/authority demand"),
    ("customs_scam", "advance_payments", 26, r"\b(?:parcel|courier|fedex|dhl|customs|airport)\b.{0,50}\b(?:detained|seized|illegal|drugs|duty|clearance fee|pay)\b", "Fake parcel detention / customs payment demand"),
    ("sextortion", "public_exposure_threats", 38, r"\b(?:nude|intimate|private|naked|recorded)\b.{0,45}\b(?:video|photo|image|clip|chat)\b.{0,50}\b(?:leak|share|post|viral|family|friends|contacts|delete)\b", "Threat to leak intimate or private media"),
    ("blackmail", "public_exposure_threats", 34, r"\b(?:leak|expose|publish|ruin|destroy|send to (?:family|boss|contacts))\b.{0,45}\b(?:pay|money|rs|inr|transfer|btc|bitcoin|hush)\b", "Blackmail or reputation exposure threat"),
    ("sextortion", "fear", 22, r"\b(?:ruin your life|destroy your reputation|shame you|tell your family)\b", "Intimidation and reputation coercion"),
    ("romance_scam", "emotional_attachment", 22, r"\b(?:darling|sweetheart|my love|marry you|army doctor|deployed overseas)\b.{0,55}\b(?:money|urgent|customs|hospital|ticket|transfer)\b", "Emotional manipulation paired with money request"),
    ("job_fraud", "advance_payments", 25, r"\b(?:work from home|part[- ]time|telegram task|like videos|data entry)\b.{0,55}\b(?:earn|rs\.?|inr|registration fee|security deposit|prepaid)\b", "Fake job offer or upfront deposit trap"),
    ("loan_fraud", "advance_payments", 25, r"\b(?:instant loan|loan approved|without documents|no cibil)\b.{0,55}\b(?:processing fee|handling fee|gst fee|pay|upi)\b", "Fraudulent instant-loan fee demand"),
    ("lottery_scam", "reward_bait", 24, r"\b(?:congratulations|won|winner|lottery|lucky draw|kbc|prize money|jackpot)\b.{0,55}\b(?:claim|fee|tax|bank|click|upi)\b", "Unrealistic prize or lottery bait"),
    ("investment_scam", "reward_bait", 25, r"\b(?:guaranteed (?:profit|return)|double your money|300%|vip trading|crypto signal|forex)\b", "Unrealistic guaranteed investment return"),
    ("tech_support_scam", "screen_sharing_or_apk", 28, r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|splashtop|airdroid)\b", "Remote screen-sharing tool request"),
    ("tech_support_scam", "screen_sharing_or_apk", 28, r"\b(?:[a-z0-9_.-]+\.apk|install unknown|enable unknown sources)\b", "Unknown APK sideloading request"),
    ("identity_theft", "confidential_data_requests", 25, r"\b(?:upload|send)\b.{0,35}\b(?:aadhaar|aadhar|pan card|passport|debit card|cvv|atm pin)\b", "Sensitive identity document harvesting"),
    ("general_scam", "financial_pressure", 14, r"\b(?:electricity|power)\b.{0,40}\b(?:disconnected|cut tonight|update bill|call)\b", "Utility disconnection scam indicator"),
    # Malayalam & Manglish (Malayalam-English) Scam Rules
    ("banking_fraud", "fear", 26, r"(?:അക്കൗണ്ട്|ബാങ്ക്\s*അക്കൗണ്ട്|കെവൈസി|KYC|എടിഎം|കാർഡ്|സിം).{0,65}(?:ബ്ലോക്ക്|താൽക്കാലികമായി\s*നിർത്തി|നിർത്തിവയ്ക്കും|നിർത്തിവച്ചു|മരവിപ്പിക്കും|സസ്‌?പെൻഡ്|റദ്ദാക്കും|അടച്ചുപൂട്ടും)", "Malayalam account or KYC suspension threat"),
    ("banking_fraud", "urgency", 20, r"(?:ഉടൻ|ഉടനെ|അടിയന്തര(?:\s*അറിയിപ്പ്)?|ഇപ്പോൾ\s*തന്നെ|24\s*മണിക്കൂറിനുള്ളിൽ|അവസാന\s*മുന്നറിയിപ്പ്|udane|ippol\s*thanne|adiyanthira)", "Malayalam / Manglish urgency pressure"),
    ("banking_fraud", "phishing", 22, r"(?:KYC|കെവൈസി|അക്കൗണ്ട്|account).{0,45}(?:അപ്‌?ഡേറ്റ്|പുതുക്കുക|സ്ഥിരീകരിക്കുക|പൂർത്തിയാക്കുക|വെരിഫൈ|update\s*cheyy|verify\s*cheyy)", "Malayalam / Manglish KYC update demand"),
    ("banking_fraud", "confidential_data_requests", 30, r"(?:OTP|ഒടിപി|ATM\s*PIN|എടിഎം\s*പിൻ|UPI\s*PIN|യുപിഐ\s*പിൻ|PIN|പിൻ|പാസ്‌?വേഡ്|password|CVV|സിവിവി|ആധാർ|പാൻ).{0,55}(?:നൽകുക|അയയ്ക്കുക|അയക്കുക|പങ്കിടുക|പറയുക|സമർപ്പിക്കുക|ടൈപ്പ്\s*ചെയ്യുക|ചെയ്യുക|ayakkuka|parayuka|nalkuka|share\s*cheyyuka|enter\s*cheyyuka|kodukkuka)", "Malayalam / Manglish OTP, PIN, or password request"),
    ("banking_fraud", "confidential_data_requests", 30, r"(?:നൽകുക|അയയ്ക്കുക|അയക്കുക|പങ്കിടുക|പറയുക|ayakkuka|share\s*cheyyuka|send\s*cheyyuka).{0,45}(?:OTP|ഒടിപി|ATM\s*PIN|എടിഎം\s*പിൻ|UPI\s*PIN|യുപിഐ\s*പിൻ|PIN|പിൻ|പാസ്‌?വേഡ്|password|CVV|സിവിവി)", "Malayalam / Manglish credential harvesting request"),
    ("banking_fraud", "fear", 24, r"(?:account|kyc|card|upi).{0,45}(?:block\s*aakum|freeze\s*aakum|nirthi\s*vekkum|suspend\s*aakum|mudangum)", "Manglish account suspension threat"),
    ("police_impersonation", "arrest_threats", 34, r"(?:ഡിജിറ്റൽ\s*അറസ്റ്റ്|അറസ്റ്റ്\s*വാറന്റ്|സൈബർ\s*പോലീസ്|സിബിഐ|കസ്റ്റംസ്).{0,60}(?:പണം|അയയ്ക്കുക|നൽകുക|കേസ്|അറസ്റ്റ്)", "Malayalam fake arrest or police intimidation"),
    ("qr_code_scam", "financial_pressure", 30, r"(?:QR|ക്യുആർ).{0,45}(?:സ്കാൻ\s*ചെയ്ത്|പണം\s*ലഭിക്കാൻ|റീഫണ്ട്|സമ്മാനം|panam\s*kittan)", "Malayalam QR-code 'receive money' trap"),
]

# Legitimate informational government/bank advisories (SRS 3.4: never assume every mention of govt agency is fraud)
BENIGN_OFFICIAL_ADVISORY_RE = re.compile(
    r"(?:\b(?:never share (?:your )?(?:otp|pin|cvv)|do not share otp|rbi kehta hai|official portal|gov\.in|org\.in|visit your nearest branch|aarodum parayaruthu|share cheyyaruthu|1930 vilikkuka)\b|പങ്കിടരുത്|നൽകരുത്|അയയ്ക്കരുത്|1930-ൽ\s*വിളിക്കുക|ഔദ്യോഗിക\s*വെബ്സൈറ്റ്)",
    re.IGNORECASE,
)


def _find_highlighted_phrases(original_text: str, deobfuscated_text: str) -> tuple[list[dict[str, Any]], set[str], set[str], int]:
    """Find exact highlighted spans in original text (AF-02), also catching disguised tokens."""
    highlights: list[dict[str, Any]] = []
    matched_categories: set[str] = set()
    matched_indicators: set[str] = set()
    rule_score = 0
    seen_spans: set[tuple[int, int]] = set()

    def _collect(pattern: str, text_to_search: str, cat: str, ind: str, weight: int, reason: str, map_to_orig: bool) -> None:
        nonlocal rule_score
        for m in re.finditer(pattern, text_to_search, re.IGNORECASE):
            s, e = m.span()
            prefix_window = text_to_search[max(0, s - 28):s]
            suffix_window = text_to_search[e:min(len(text_to_search), e + 24)]
            if NEGATION_PREFIX_RE.search(prefix_window) or INDIC_NEGATION_SUFFIX_RE.search(m.group(0) + suffix_window):
                # Do not flag defensive safety advice like "Never share your OTP" or "OTP ആരോടും പങ്കിടരുത്"
                continue
            phrase = original_text[s:e] if not map_to_orig else m.group(0)
            if map_to_orig and original_text:
                # Best-effort locate fragment back in original text
                idx = original_text.lower().find(m.group(0).lower()[:12])
                if idx >= 0:
                    s, e = idx, min(len(original_text), idx + len(m.group(0)))
                    phrase = original_text[s:e]
                else:
                    s, e = 0, min(len(original_text), len(m.group(0)))
            if (s, e) not in seen_spans:
                seen_spans.add((s, e))
                highlights.append({
                    "phrase": phrase,
                    "start": s,
                    "end": e,
                    "category": cat,
                    "indicator": ind,
                    "reason": reason,
                })
            matched_categories.add(cat)
            matched_indicators.add(ind)
            rule_score += weight

    for cat, ind, weight, pat, reason in EXPLAINABLE_PHRASE_RULES:
        before = len(highlights)
        _collect(pat, original_text, cat, ind, weight, reason, map_to_orig=False)
        if len(highlights) == before and deobfuscated_text != original_text:
            _collect(pat, deobfuscated_text, cat, ind, weight, reason, map_to_orig=True)

    return highlights, matched_categories, matched_indicators, rule_score


def _build_realtime_alert(
    risk_level: str,
    categories: list[str],
    indicators: list[str],
    explanation: str,
    actions: list[str],
    has_malicious_url: bool,
) -> dict[str, Any]:
    """Map detection into SRS Module 3 (3.11-3.12) real-time alert schema."""
    if "sextortion" in categories or "blackmail" in categories:
        alert_type = "potential_blackmail"
    elif "police_impersonation" in categories or "authority_impersonation" in categories:
        alert_type = "authority_impersonation"
    elif "upi_fraud" in categories or "qr_code_scam" in categories:
        alert_type = "suspicious_upi_request"
    elif "banking_fraud" in categories:
        alert_type = "suspicious_banking_request"
    elif "identity_theft" in categories or "confidential_data_requests" in indicators:
        alert_type = "personal_information_exposure"
    elif has_malicious_url:
        alert_type = "suspicious_website"
    elif "phishing" in categories:
        alert_type = "phishing_attempt"
    else:
        alert_type = "phishing_attempt" if risk_level in ("High", "Critical") else "none"

    return {
        "alert_triggered": risk_level in ("Medium", "High", "Critical"),
        "alert_type": alert_type,
        "category": categories[0] if categories else "general",
        "risk_level": risk_level,
        "explanation": explanation,
        "indicators": indicators,
        "action": actions[0] if actions else "Verify independently before acting.",
        "report_option": True,
        "emergency_support": risk_level in ("High", "Critical") or alert_type in ("potential_blackmail", "authority_impersonation", "suspicious_upi_request"),
        "monitoring_scope_notice": "Analysis runs only on content you explicitly submit or authorize; private conversations are never silently monitored.",
    }


def analyze_text(
    text: str,
    db: Session | None = None,
    source_type: str = "text",
    language_hint: str | None = None,
) -> dict[str, Any]:
    """Full SRS Module 1, 3, 4, 5, 10, AF-02/09/11 analysis pipeline."""
    raw = (text or "").strip()

    # 1. Dedicated Self-Harm / Immediate Danger Pre-Check (SRS 3.25 & 16.3)
    crisis = detect_immediate_crisis(raw)
    if crisis["is_crisis"]:
        return {
            "crisis_triggered": True,
            "crisis_details": crisis,
            "is_scam": False,
            "risk_level": "Critical",
            "risk_score": 100,
            "confidence": 1.0,
            "primary_category": "emergency_human_support",
            "categories": [],
            "indicators": ["immediate_crisis_or_self_harm"],
            "highlighted_phrases": [
                {"phrase": p, "start": raw.lower().find(p.lower()), "end": raw.lower().find(p.lower()) + len(p), "category": "emergency", "indicator": "crisis", "reason": "Crisis / immediate safety indicator"}
                for p in crisis["matched_phrases"]
            ],
            "language": detect_language(raw),
            "explanation": crisis["priority_message"],
            "recommended_actions": crisis["emergency_actions"],
            "screen_share_or_apk_warning": False,
            "needs_human_review": False,
            "realtime_alert": {
                "alert_triggered": True,
                "alert_type": "human_emergency_support",
                "category": "emergency_human_support",
                "risk_level": "Critical",
                "explanation": crisis["priority_message"],
                "indicators": crisis["matched_phrases"],
                "action": "Call 112 or Tele-MANAS 14416 immediately.",
                "report_option": False,
                "emergency_support": True,
                "monitoring_scope_notice": crisis["privacy_notice"],
            },
            "model_version": "2.1.0",
        }

    # 2. Adversarial Normalization & Language Detection (AF-11, Module 10)
    norm = normalize_for_detection(raw)
    deobf = norm["deobfuscated"]
    lang_info = detect_language(raw)
    if language_hint and language_hint != "auto":
        lang_info["user_hint"] = language_hint

    # Prompt-injection attempt check (AF-11)
    prompt_injection_detected = any(re.search(p, deobf, re.IGNORECASE) for p in PROMPT_INJECTION_PATTERNS)

    # 3. Screen-sharing / Unknown APK Check (AF-09)
    screen_apk_reasons: list[str] = []
    for pat, label in SCREEN_SHARE_APK_PATTERNS:
        if re.search(pat, deobf, re.IGNORECASE):
            screen_apk_reasons.append(label)
    screen_share_or_apk_warning = len(screen_apk_reasons) > 0

    # 4. Explainable Trigger Phrase Highlighting (AF-02)
    highlights, rule_cats, rule_inds, rule_score = _find_highlighted_phrases(raw, deobf)

    # 5. Embedded URL Inspection (strip trailing sentence punctuation)
    found_urls = [u.rstrip(".,;:!?)") for u in URL_IN_TEXT_RE.findall(norm["normalized"])]
    url_results = [analyze_url(u, db=db) for u in found_urls[:3] if u]
    max_url_risk = max((u["risk_score"] for u in url_results), default=0)
    has_malicious_url = any(u["is_malicious"] for u in url_results)

    # 6. ML Ensemble Inference (SMS/Multilingual + Phishing + Job + Multi-label Categories & Indicators)
    models = _get_models()
    sms_prob = phishing_prob = job_prob = 0.0
    ml_cats: list[str] = []
    ml_inds: list[str] = []

    # Space-relaxed OCR fallback if OCR glued words together without spaces
    compact_deobf = deobf.lower()
    if len(deobf) >= 40 and len(deobf.split()) <= 5:
        for kw in ("urgent", "sbi", "hdfc", "bank", "account", "blocked", "suspended", "anydesk", "teamviewer", "share", "otp", "pin", "kyc", "immediately", "verify"):
            if kw in compact_deobf:
                compact_deobf = compact_deobf.replace(kw, f" {kw} ")
        compact_deobf = re.sub(r"\s+", " ", compact_deobf).strip()
        if compact_deobf != deobf:
            _, extra_cats, extra_inds, extra_score = _find_highlighted_phrases(compact_deobf, compact_deobf)
            rule_cats.update(extra_cats)
            rule_inds.update(extra_inds)
            rule_score = max(rule_score, extra_score)
            for pat, label in SCREEN_SHARE_APK_PATTERNS:
                if re.search(pat, compact_deobf, re.IGNORECASE) and label not in screen_apk_reasons:
                    screen_apk_reasons.append(label)
                    screen_share_or_apk_warning = True
            deobf_for_ml = compact_deobf
        else:
            deobf_for_ml = deobf
    else:
        deobf_for_ml = deobf

    if "sms" in models:
        sms_prob = float(models["sms"]["pipeline"].predict_proba([deobf_for_ml])[0, 1])
    if "phishing" in models:
        phishing_prob = float(models["phishing"]["pipeline"].predict_proba([deobf_for_ml])[0, 1])
    if "job_scams" in models and any(w in deobf_for_ml.lower() for w in ("job", "work", "salary", "hiring", "resume", "apply", "earn", "position")):
        job_prob = float(models["job_scams"]["pipeline"].predict_proba([deobf_for_ml])[0, 1])
    if "categories" in models:
        cat_probs = models["categories"]["pipeline"].predict_proba([deobf_for_ml])[0]
        cat_thresh = models["categories"]["threshold"]
        ml_cats = [
            c for c, p in zip(models["categories"]["classes"], cat_probs) if float(p) >= cat_thresh
        ]
    if "indicators" in models:
        ind_probs = models["indicators"]["pipeline"].predict_proba([deobf_for_ml])[0]
        ind_thresh = models["indicators"]["threshold"]
        ml_inds = [
            ind for ind, p in zip(models["indicators"]["classes"], ind_probs) if float(p) >= ind_thresh
        ]

    # Combine probabilities carefully (avoid phishing model false positives on short casual chats)
    word_count = len(deobf_for_ml.split())
    if word_count >= 12 or found_urls:
        top_ml_prob = max(sms_prob, phishing_prob * 0.92, job_prob * 0.9)
    else:
        top_ml_prob = max(sms_prob, job_prob * 0.85)

    # 7. Check for benign informational official advisory (SRS 3.4 nuance)
    has_official_advisory_cue = bool(BENIGN_OFFICIAL_ADVISORY_RE.search(deobf_for_ml))
    coercive_rule_score = rule_score
    if has_official_advisory_cue and coercive_rule_score == 0 and not has_malicious_url and not screen_share_or_apk_warning:
        top_ml_prob = min(top_ml_prob, 0.25)
        ml_cats = []
        ml_inds = []

    # Adversarial obfuscation penalty (zero-width, Cyrillic homoglyphs, prompt injection)
    adv_bonus = 0
    if norm["obfuscation_detected"]:
        adv_bonus += 15
    if prompt_injection_detected:
        adv_bonus += 25

    combined_score = int(
        min(
            100,
            max(
                coercive_rule_score + adv_bonus + (20 if has_malicious_url else 0),
                int(top_ml_prob * 68 + min(35, coercive_rule_score * 0.65) + adv_bonus + max_url_risk * 0.35),
            ),
        )
    )

    if combined_score >= 80:
        risk_level = "Critical"
        is_scam = True
    elif combined_score >= 55:
        risk_level = "High"
        is_scam = True
    elif combined_score >= 30:
        risk_level = "Medium"
        is_scam = False
    else:
        risk_level = "Low"
        is_scam = False

    # Merge multi-label categories & indicators
    all_categories = list(dict.fromkeys(list(rule_cats) + (ml_cats if (is_scam or risk_level == "Medium") else [])))
    if has_malicious_url and "phishing" not in all_categories:
        all_categories.append("phishing")
    if not all_categories and is_scam:
        all_categories = ["general_scam"]

    all_indicators = list(dict.fromkeys(list(rule_inds) + (ml_inds if (is_scam or risk_level == "Medium") else [])))
    if norm["obfuscation_detected"]:
        all_indicators.append("disguised_spelling_or_homoglyphs")
    if prompt_injection_detected:
        all_indicators.append("adversarial_prompt_injection_attempt")
    if screen_share_or_apk_warning:
        all_indicators.append("screen_sharing_or_unknown_apk")

    confidence = round(
        float(
            min(0.99, max(top_ml_prob, combined_score / 100.0))
            if is_scam
            else min(0.99, max(1.0 - top_ml_prob, 1.0 - combined_score / 100.0))
        ),
        4,
    )
    # SRS 16.3: Low-confidence / borderline cases go to human review
    needs_human_review = (0.38 <= confidence <= 0.66) or (
        is_scam and top_ml_prob < 0.35 and coercive_rule_score < 45
    )

    primary_category = all_categories[0] if all_categories else "legitimate"

    # Build tailored explanation & actions
    reasons = list(dict.fromkeys([h["reason"] for h in highlights]))
    if screen_apk_reasons:
        reasons.extend(screen_apk_reasons)
    if has_malicious_url:
        reasons.append("Contains high-risk or impersonated URL(s)")
    if norm["obfuscation_detected"]:
        reasons.append("Detected disguised spelling, zero-width characters, or lookalike homoglyphs")
    if prompt_injection_detected:
        reasons.append("Message attempted classifier prompt-injection manipulation")

    if is_scam:
        cat_desc = ", ".join(c.replace("_", " ").title() for c in all_categories[:3])
        explanation = (
            f"{risk_level} risk ({combined_score}/100) matching {cat_desc}. "
            + ("Key signals: " + "; ".join(reasons) + "." if reasons else f"ML scam probability: {top_ml_prob:.2f}.")
        )
    elif risk_level == "Medium":
        explanation = (
            f"Moderate risk ({combined_score}/100). "
            + ("Observed cues: " + "; ".join(reasons) + ". " if reasons else "")
            + "Verify directly through official channels before taking any action."
        )
    else:
        if any(w in deobf.lower() for w in ("rbi", "income tax", "police", "bank", "customs")):
            explanation = (
                "No coercive threat, payment demand, or malicious link was detected, though an institution was mentioned. "
                "Verify any official action directly on a verified .gov.in / .org.in or official banking app."
            )
        else:
            explanation = (
                f"Low risk ({combined_score}/100): no strong scam indicators detected. "
                "Automated checks cannot guarantee 100% safety; remain cautious if asked for money, OTPs, or personal data."
            )

    # Category-specific guidance & Module 4 / 5 / AF-09 actions
    actions: list[str] = []
    if screen_share_or_apk_warning:
        actions.append("CRITICAL (AF-09): Do NOT install unknown .apk files or any screen-sharing app (AnyDesk/TeamViewer/RustDesk).")
    if "sextortion" in all_categories or "blackmail" in all_categories:
        actions.extend([
            "This is a crime and NOT your fault. Do NOT pay or send any intimate/personal media.",
            "Preserve screenshots, phone numbers, URLs, and payment IDs before blocking.",
            "Lock down social media privacy settings and report at 1930 or https://cybercrime.gov.in/.",
            "Reach out to trusted contacts or Tele-MANAS (14416) / Women Helpline (181) for support.",
        ])
    elif "police_impersonation" in all_categories or "authority_impersonation" in all_categories:
        actions.extend([
            "There is NO 'digital arrest' under Indian law. Hang up immediately if on a video call.",
            "Do NOT pay to 'cancel' an FIR or clear a customs parcel.",
            "Verify independently via official .gov.in portals or call 1930 / 112.",
        ])
    elif is_scam:
        actions.extend([
            "Do NOT click links, share OTP/UPI PIN/CVV, or transfer money.",
            "Verify only through official apps or manually typed official websites.",
            "If money was lost, use 'I Have Been Scammed' immediately and call 1930.",
        ])
    else:
        actions.extend([
            "Verify sender identity independently if money, links, or KYC updates are involved.",
            "Never share OTPs, passwords, or UPI PINs with anyone.",
        ])

    cat_map = {c["slug"]: c["guidance"] for c in THREAT_CATEGORIES_SEED}
    if primary_category in cat_map and cat_map[primary_category] not in actions:
        actions.append(cat_map[primary_category])

    realtime_alert = _build_realtime_alert(
        risk_level=risk_level,
        categories=all_categories,
        indicators=all_indicators,
        explanation=explanation,
        actions=actions,
        has_malicious_url=has_malicious_url,
    )

    return {
        "crisis_triggered": False,
        "crisis_details": None,
        "is_scam": is_scam,
        "risk_level": risk_level,
        "risk_score": combined_score,
        "confidence": confidence,
        "primary_category": primary_category,
        "categories": all_categories,
        "indicators": all_indicators,
        "highlighted_phrases": highlights,
        "language": lang_info,
        "explanation": explanation,
        "reasons": reasons,
        "recommended_actions": actions,
        "urls_found": url_results,
        "screen_share_or_apk_warning": screen_share_or_apk_warning,
        "screen_share_or_apk_reasons": screen_apk_reasons,
        "adversarial_flags": {
            "obfuscation_detected": norm["obfuscation_detected"],
            "zero_width_count": norm["zero_width_count"],
            "homoglyph_count": norm["homoglyph_count"],
            "leetspeak_count": norm["leetspeak_count"],
            "prompt_injection_detected": prompt_injection_detected,
        },
        "ml_scores": {
            "sms_multilingual_prob": round(sms_prob, 4),
            "phishing_prob": round(phishing_prob, 4),
            "job_scam_prob": round(job_prob, 4),
        },
        "needs_human_review": needs_human_review,
        "realtime_alert": realtime_alert,
        "source_type": source_type,
        "model_version": "2.1.0",
    }
