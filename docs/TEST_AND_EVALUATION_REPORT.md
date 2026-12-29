# CyberGuardian AI — Model Evaluation & Test Report

Generated from `models/evaluation_report.json` (trained on local `data/` corpora) and automated `pytest` verification.

## 1. Dataset Integrity & Leakage Controls (SRS 16.2 & 16.3)
- Exact duplicate training samples and any training texts appearing in validation or test splits were strictly removed prior to training:
  - **DIFrauD Phishing**: 88 training duplicates removed, 52 train/val/test overlaps removed (`train=12,077`, `val=1,527`, `test=1,528`).
  - **DIFrauD Job Scams**: 7 training duplicates removed, 2 train/val/test overlaps removed (`train=11,427`, `val=1,429`, `test=1,430`).
  - **Multilingual SMS & Indian/Hinglish Corpus** (DIFrauD SMS + ScamShield + Indian Scam SMS Audited + Indian Spam CSV + UCI SMS Spam): 8,372 training duplicates removed, 4,169 train/val/test overlaps removed (`train=70,442`, `val=9,207`, `test=9,218`).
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

### Multilingual SMS & Indian/Hinglish Combined Classifier
| Candidate | Val Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Naive Bayes | 0.78 | 0.9538 | 0.9186 | 0.9563 | 0.9371 | 0.0476 | 0.0437 |
| Logistic Regression | 0.62 | 0.9734 | 0.9680 | 0.9578 | 0.9629 | 0.0178 | 0.0422 |
| XGBoost (SVD-120) | 0.45 | 0.9630 | 0.9434 | 0.9545 | 0.9489 | 0.0322 | 0.0455 |
| **Linear SVM (Selected)** | **0.44** | **0.9782** | **0.9687** | **0.9708** | **0.9697** | **0.0176** | **0.0292** |

#### Per-Language Test Breakdown (Selected Linear SVM, SRS 16.3)
| Language Code | Samples | Recall | False-Positive Rate | F1 |
|---|---:|---:|---:|---:|
| `en` | 8,317 | 0.9708 | 0.0178 | 0.9700 |
| `hi` | 477 | 0.8000 | 0.0000 | 0.8889 |
| `hinglish` | 372 | 0.9868 | 0.0556 | 0.9761 |
| `bn_en` | 13 | 0.8571 | 0.0000 | 0.9231 |
| `mr_en` | 13 | 1.0000 | 0.2857 | 0.8571 |
| `ta_en` | 13 | 1.0000 | 0.0000 | 1.0000 |
| `te_en` | 13 | 1.0000 | 0.0000 | 1.0000 |

### Multi-Label Classifiers (One-vs-Rest Logistic Regression)
- **17 SRS Threat Categories** (`37,630` samples): `micro_f1 = 0.9381`, `macro_f1 = 0.8708`.
- **11 Social Engineering & Manipulation Indicators** (`20,693` samples): `micro_f1 = 0.9666`.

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
- `tests/test_robustness.py`: Disguised leetspeak, zero-width characters, Cyrillic homoglyphs, prompt-injection resistance, non-coercive government-mention nuance, self-harm override priority, Node.js syntax check for web/extension JS, and pure-JS offline model parity check.
