# CyberGuardian AI — Model Evaluation & Test Report

Generated from `models/evaluation_report.json` (trained on local `data/` corpora) and automated `pytest` verification.

## 1. Dataset Integrity & Leakage Controls (SRS 16.2 & 16.3)
- Exact duplicate training samples and any training texts appearing in validation or test splits were strictly removed prior to training:
  - **DIFrauD Phishing**: 88 training duplicates removed, 52 train/val/test overlaps removed (`train=12,077`, `val=1,527`, `test=1,528`).
  - **DIFrauD Job Scams**: 7 training duplicates removed, 2 train/val/test overlaps removed (`train=11,427`, `val=1,429`, `test=1,430`).
  - **Multilingual SMS & Indian/Hinglish Corpus** (DIFrauD SMS + ScamShield + Indian Scam SMS Audited + Indian Spam CSV + UCI SMS Spam + `ml/multilingual_corpus.py` across 8 Indian languages): 8,372 training duplicates removed, 4,169 train/val/test overlaps removed (`train=70,520`, `val=9,239`, `test=9,242`).
  - **Dedicated Indic & Regional Classifier** (`hi`, `hinglish`, `bn`, `bn_en`, `ml`, `ml_en`, `ta`, `ta_en`, `kn`, `kn_en`, `te`, `te_en`, `mr`, `mr_en`): `train=9,833`, `val=924`, `test=925` using language-balanced sample weighting.
  - **PhiUSIIL URL Dataset**: Deduplicated to `235,370` unique URLs (`train=188,296`, `val=23,537`, `test=23,537`). Strictly **40 prediction-time URL-only features** were extracted via `ml/url_features.py` (all post-fetch HTML/DOM columns such as `LineOfCode` and `URLSimilarityIndex` were excluded to prevent data leakage).
- Decision thresholds were tuned exclusively on **validation splits** and evaluated once on held-out **test splits**.

## 2. Model Evaluation Results (Held-Out Test Split)

### DIFrauD Phishing (Deceptive Class)
| Candidate | Val Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Naive Bayes | 0.65 | 0.9450 | 0.9645 | 0.8947 | 0.9283 | 0.0217 | 0.1053 |
| Logistic Regression | 0.34 | 0.9849 | 0.9803 | 0.9819 | 0.9811 | 0.0130 | 0.0181 |
| **Linear SVM (Selected)** | **0.42** | **0.9889** | **0.9917** | **0.9803** | **0.9859** | **0.0054** | **0.0197** |

### DIFrauD Job Scams (Class-Weighted for Imbalance)
| Candidate | Val Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Naive Bayes | 0.40 | 0.9629 | 0.8182 | 0.1500 | 0.2535 | 0.0015 | 0.8500 |
| Logistic Regression (balanced) | 0.76 | 0.9748 | 0.8750 | 0.4667 | 0.6087 | 0.0029 | 0.5333 |
| **Linear SVM (balanced, Selected)** | **0.43** | **0.9762** | **0.8824** | **0.5000** | **0.6383** | **0.0029** | **0.5000** |

### Multilingual SMS & Indian/Hinglish Combined Classifier (Selected: Logistic Regression)
| Candidate | Val Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Naive Bayes | 0.80 | 0.9540 | 0.9226 | 0.9523 | 0.9372 | 0.0450 | 0.0477 |
| **Logistic Regression (Selected)** | **0.56** | **0.9745** | **0.9637** | **0.9655** | **0.9646** | **0.0205** | **0.0345** |
| Linear SVM | 0.51 | 0.9767 | 0.9710 | 0.9643 | 0.9676 | 0.0162 | 0.0357 |
| XGBoost (SVD-120) | 0.42 | 0.9609 | 0.9378 | 0.9550 | 0.9463 | 0.0357 | 0.0450 |

### Dedicated Indic & Regional Multilingual Classifier (`indic_multilingual_clf.joblib`)
| Candidate | Val Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Naive Bayes | 0.78 | 0.8724 | 0.7253 | 0.9477 | 0.8218 | 0.1614 | 0.0523 |
| Logistic Regression | 0.67 | 0.9719 | 0.9745 | 0.9338 | 0.9537 | 0.0110 | 0.0662 |
| **Linear SVM (Selected)** | **0.69** | **0.9805** | **0.9856** | **0.9512** | **0.9681** | **0.0063** | **0.0488** |

#### Per-Language Held-Out Test Breakdown (`indic_multilingual_clf.joblib`, `en` from `sms_multilingual_clf.joblib`)
| Language Code | Samples | Precision | Recall | F1 | FPR | Confusion Matrix (TN / FP / FN / TP) |
|---|---:|---:|---:|---:|---:|---|
| `en` | 8,317 | 0.9640 | 0.9665 | 0.9652 | 0.0209 | 5163 / 110 / 102 / 2942 |
| `hi` | 479 | 1.0000 | 0.6667 | 0.8000 | 0.0000 | 458 / 0 / 7 / 14 |
| `hinglish` | 372 | 0.9824 | 0.9781 | 0.9802 | 0.0278 | 140 / 4 / 5 / 223 |
| `bn` | 5 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 2 / 0 / 0 / 3 |
| `bn_en` | 15 | 1.0000 | 0.8750 | 0.9333 | 0.0000 | 7 / 0 / 1 / 7 |
| `ml` | 4 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 2 / 0 / 0 / 2 |
| `ml_en` | 2 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1 / 0 / 0 / 1 |
| `ta` | 2 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1 / 0 / 0 / 1 |
| `ta_en` | 13 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 6 / 0 / 0 / 7 |
| `kn` | 2 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1 / 0 / 0 / 1 |
| `te` | 2 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1 / 0 / 0 / 1 |
| `te_en` | 13 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 7 / 0 / 0 / 6 |
| `mr` | 3 | 1.0000 | 0.5000 | 0.6667 | 0.0000 | 1 / 0 / 1 / 1 |
| `mr_en` | 13 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 7 / 0 / 0 / 6 |

#### End-to-End Hybrid Pipeline Language Evaluation (`tests/test_multilingual_all_languages.py`, 12 msgs/language)
| Language | Precision | Recall | F1 | FPR | Confusion Matrix (TN / FP / FN / TP) |
|---|---:|---:|---:|---:|---|
| English (`en`) | 1.0000 | 0.8750 | 0.9333 | 0.0000 | 4 / 0 / 1 / 7 |
| Bengali (`bn`) | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 4 / 0 / 0 / 8 |
| Hindi (`hi`) | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 4 / 0 / 0 / 8 |
| Malayalam (`ml`) | 1.0000 | 0.8750 | 0.9333 | 0.0000 | 4 / 0 / 1 / 7 |
| Tamil (`ta`) | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 4 / 0 / 0 / 8 |
| Kannada (`kn`) | 1.0000 | 0.8750 | 0.9333 | 0.0000 | 4 / 0 / 1 / 7 |
| Telugu (`te`) | 1.0000 | 0.8750 | 0.9333 | 0.0000 | 4 / 0 / 1 / 7 |
| Marathi (`mr`) | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 4 / 0 / 0 / 8 |

### Multi-Label Classifiers (One-vs-Rest Logistic Regression)
- **17 SRS Threat Categories** (`38,098` samples): `micro_f1 = 0.9332`, `macro_f1 = 0.9031`.
- **11 Social Engineering & Manipulation Indicators** (`21,161` samples): `micro_f1 = 0.9621`.

### Phishing URL Models (PhiUSIIL, 40 Prediction-Time URL Features Only)
| Candidate | Val Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Random Forest | 0.50 | 0.9983 | 0.9996 | 0.9964 | 0.9980 | 0.0003 | 0.0036 |
| **XGBoost (Selected)** | **0.63** | **0.9983** | **0.9998** | **0.9961** | **0.9980** | **0.0001** | **0.0039** |

### On-Device Offline Model (AF-10)
- `models/on_device_model.json` / `static/models/on_device_model.json` / `android/app/src/main/assets/on_device_model.json`: 2,200 TF-IDF features (`72 KB`) executing locally in browser JS and Android Kotlin with zero network calls.

## 3. Automated Test Suite Coverage (`tests/`)
- `tests/test_unit_ml_and_utils.py`: ML artifact integrity, overlap purge checks, normalization/language detection (all 8 SRS languages + Hinglish), Argon2/Fernet/JWT security, URL feature extraction, crisis detector, FIR draft distinction.
- `tests/test_url_and_qr.py`: URL phishing & typosquatting detection, SRS 3.10 never-safe disclaimer, OpenCV QR decoding & UPI payment-initiation warnings, malformed UPI flags.
- `tests/test_ocr_and_media.py`: OpenCV + RapidOCR screenshot text extraction & scam scoring, embedded QR extraction inside screenshots, WAV audio & AVI video screening with SRS 3.42 uncertainty disclaimers.
- `tests/test_api_integration.py`: Full HTTP integration across auth, preferences, text/WhatsApp/share-check detection, Check Before You Pay (AF-03), I Have Been Scammed checklist (AF-04), Feedback human review (AF-05), Community lookup & appeal (AF-06), Trusted contacts confirmation (AF-07), Consented evidence & case management, Complaint drafts, Support chat crisis priority, Knowledge/Quizzes/Breach check, and RBAC Admin endpoints.
- `tests/test_security_and_privacy.py`: Security headers, SQL injection resistance, horizontal privilege isolation, upload magic-byte spoofing rejection, and account/history deletion.
- `tests/test_robustness.py`: Disguised leetspeak, zero-width characters, Cyrillic homoglyphs, prompt-injection resistance, non-coercive government-mention nuance, Malayalam/Manglish regressions, self-harm override priority, Node.js syntax check for web/extension JS, and pure-JS offline model parity check.
- `tests/test_multilingual_all_languages.py`: Per-language evaluation across all 8 SRS languages (`en`, `bn`, `hi`, `ml`, `ta`, `kn`, `te`, `mr`), mixed-language/Romanized messages, obfuscated/spelling variants, Bengali indicator and script-isolation checks (`U+0964` danda), and unsupported-script human-review gating (38/38 total tests passing).
