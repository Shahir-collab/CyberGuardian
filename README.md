# CyberGuardian AI (SRS v2.1)

**Intelligent Cyber Threat Detection, Prevention, and Emergency Response System**

CyberGuardian AI covers the full cyber-protection lifecycle across India-focused and global threats: **Detect. Prevent. Protect. Respond.**

## Architecture & Deliverables
- **Backend API & Web App (`main.py`, `app/`, `templates/index.html`, `static/`)**: FastAPI + SQLAlchemy 2.0 (PostgreSQL or SQLite) implementing all 17 SRS Section 8.1 database tables, Argon2 password hashing, JWT authentication + RBAC, persistent Fernet encryption at rest, security headers, and anonymous-first scanning.
- **ML Training & Inference (`ml/`, `models/`)**: Reproducible training pipeline (`ml/train_models.py`) trained on `data/` datasets (`DIFrauD`, `UCI SMS Spam Collection`, `indian_spam.csv`, `Ridham115/indian-scam-sms-synthetic-audited`, `ScamShield`, `PhiUSIIL`) with strict train/validation/test deduplication and zero URL feature leakage.
- **Chrome Manifest V3 Browser Extension (`extension/`)**: Permission-based URL & page-structure scanner with deceptive login detection, brand impersonation banner, context-menu Scan (**AF-01**), offline fallback (**AF-10**), and zero credential/password/OTP collection.
- **Android Kotlin + Jetpack Compose App (`android/`)**: Android 9+ (`minSdk = 28`) project supporting **AF-01** `ACTION_SEND` share-to-check (text, links, images), **AF-03** Check Before You Pay, **AF-04** "I Have Been Scammed" emergency dialer/checklist, **AF-08** Simple Mode + Android `TextToSpeech` read-aloud, and **AF-10** bundled offline TF-IDF + LogisticRegression detector (`on_device_model.json`).
- **API Collection (`postman/CyberGuardian_AI.postman_collection.json`)**: Ready-to-import Postman test suite.
- **Test & Evaluation Report (`docs/TEST_AND_EVALUATION_REPORT.md`)**: Detailed ML benchmarks and automated test results.

## Implemented SRS Modules & Features (v2.1)
1. **Module 1 (AI Scam Detection)**: Single message & conversation scanning, 17-category multi-label classification, authority impersonation detection with non-coercive official-mention nuance, OpenCV + RapidOCR/Tesseract screenshot extraction with editable user review, calibrated risk scoring (`Low`/`Medium`/`High`/`Critical`) with explanations, and borderline human-review flagging.
2. **Module 2 (URL & QR Scanner)**: `tldextract` + XGBoost/Random Forest URL analysis, brand typosquatting & shortener detection, OpenCV multi-pass QR/UPI decoder with explicit warning that scanning a payment QR initiates an outgoing payment and does not credit money, and never-safe low-risk disclaimers.
3. **Module 3 (Real-Time Threat Alerts)**: Structured alert payloads across all 7 alert types with strict permission/privacy scope notice.
4. **Module 4 (Blackmail & Sextortion Assistance)**: Dedicated safety guidance, anti-payment warnings, consented encrypted evidence vault, and intimate-media protection.
5. **Module 5 (Financial Fraud Response)**: Indian bank & UPI PSP fraud directories (`SBI`, `HDFC`, `ICICI`, `Axis`, `Kotak`, `PNB`, `GPay`, `PhonePe`, `Paytm`) with explicit disclaimer that the app cannot freeze/reverse funds without bank authorization.
6. **Module 6 (Cybercrime Reporting & FIR Assistant)**: Interactive complaint & FIR draft generator with explicit user review/approval and clear distinction between portal complaint drafts and official police FIRs.
7. **Module 7 (Emergency & Mental Health Support)**: Verified helplines (`112`, `1930`, `181`, `14416` Tele-MANAS, `1800-599-0019` Kiran, `1098`) and dedicated **pre-classifier** self-harm & immediate-danger crisis escalation.
8. **Module 8 (Personal Data & Identity Protection)**: Aadhaar/PAN/OTP/UPI safety guides, 8-section Privacy Assistant, local browser password strength meter, and SHA-256 prefix identifier breach check.
9. **Module 9 (Awareness & Prevention)**: All 10 cyber hygiene articles, scam library, verified Scam of the Day cards, and quizzes across all 7 SRS topics.
10. **Module 10 (Multilingual Support)**: 8 languages (`en`, `ml`, `hi`, `ta`, `kn`, `te`, `bn`, `mr`) + Hinglish/code-mixed detection.
11. **Modules 11 & 12 (ML Training & RBAC Admin Dashboard)**: Anonymized analytics, category management, feedback human-review queue, community report moderation & appeals, and model version benchmarks.
12. **Module 13 (Accounts & Case Management)**: Optional accounts, privacy preferences & deletion, incident case tracking (`user_entered` vs `verified_official` status distinction), and JSON export.
13. **Module 14 (Voice & Video Screening — Extended)**: Audio metadata & transcript analysis + video deepfake/manipulation heuristics with explicit uncertainty disclaimer.
14. **Module 15 (AF-01 through AF-11)**: Share-to-check, exact phrase highlighting (`<mark>`), Check Before You Pay, "I Have Been Scammed" timestamped checklist, Mark Result Wrong feedback, Unverified Community Lookup + Appeal route, User-confirmed Trusted-Contact alerts, Elderly Simple Mode + Read-Aloud, Screen-sharing/APK warnings, On-device offline model, and Adversarial/Prompt-Injection robustness tests.

## Quickstart
```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Re-train ML models from data/
python ml/train_models.py

# 3. Initialize DB and optionally create an admin user
python -m app.bootstrap --create-admin --username cg_admin --password "YourStrongPassword#2026"

# 4. Run web & API server
uvicorn main:app --host 0.0.0.0 --port 8000

# 5. Run full automated test suite
python -m pytest -v
```

## Docker
```bash
docker build -t cyberguardian-ai .
docker run -p 8000:8000 cyberguardian-ai
```
