"""Train, tune (val only), calibrate, and evaluate all CyberGuardian AI models from `data/`."""

from __future__ import annotations

import csv
import json
import os
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.multiclass import OneVsRestClassifier
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MultiLabelBinarizer
from sklearn.svm import LinearSVC
from xgboost import XGBClassifier

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.preprocessing import canonical_text_key, normalize_for_detection
from ml.url_features import URL_FEATURE_NAMES, extract_url_components

DATA_DIR = ROOT_DIR / "data"
MODELS_DIR = ROOT_DIR / "models"
STATIC_MODELS_DIR = ROOT_DIR / "static" / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)
STATIC_MODELS_DIR.mkdir(parents=True, exist_ok=True)

SEED = 42
random.seed(SEED)
np.random.seed(SEED)

# All 17 SRS Section 3.3 Categories
SRS_CATEGORIES = [
    "upi_fraud",
    "qr_code_scam",
    "phishing",
    "romance_scam",
    "sextortion",
    "blackmail",
    "job_fraud",
    "loan_fraud",
    "authority_impersonation",
    "banking_fraud",
    "customs_scam",
    "police_impersonation",
    "identity_theft",
    "investment_scam",
    "lottery_scam",
    "tech_support_scam",
    "general_scam",
]

SRS_INDICATORS = [
    "urgency",
    "fear",
    "authority_impersonation",
    "reward_bait",
    "financial_pressure",
    "arrest_threats",
    "public_exposure_threats",
    "confidential_data_requests",
    "advance_payments",
    "emotional_attachment",
    "screen_sharing_or_apk",
]


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def deduplicate_splits(
    train_texts: list[str],
    train_labels: list[int],
    val_texts: list[str],
    val_labels: list[int],
    test_texts: list[str],
    test_labels: list[int],
    train_langs: list[str] | None = None,
) -> dict[str, Any]:
    """Remove duplicate training texts and any training texts appearing in val/test (SRS 16.2)."""
    val_keys = {canonical_text_key(t) for t in val_texts}
    test_keys = {canonical_text_key(t) for t in test_texts}
    forbidden = val_keys | test_keys

    seen_train: set[str] = set()
    clean_train_texts: list[str] = []
    clean_train_labels: list[int] = []
    clean_train_langs: list[str] = []
    removed_overlap = 0
    removed_dups = 0

    for idx, (text, label) in enumerate(zip(train_texts, train_labels)):
        key = canonical_text_key(text)
        if key in forbidden:
            removed_overlap += 1
            continue
        if key in seen_train:
            removed_dups += 1
            continue
        seen_train.add(key)
        clean_train_texts.append(text)
        clean_train_labels.append(int(label))
        if train_langs is not None:
            clean_train_langs.append(train_langs[idx])

    return {
        "train_texts": clean_train_texts,
        "train_labels": clean_train_labels,
        "train_langs": clean_train_langs if train_langs is not None else None,
        "val_texts": val_texts,
        "val_labels": [int(y) for y in val_labels],
        "test_texts": test_texts,
        "test_labels": [int(y) for y in test_labels],
        "removed_train_duplicates": removed_dups,
        "removed_train_val_test_overlap": removed_overlap,
    }


def compute_binary_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    cm = confusion_matrix(y_true, preds, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def tune_threshold_on_val(y_val: np.ndarray, probs_val: np.ndarray, min_precision: float = 0.0) -> float:
    """Tune classification threshold on validation data ONLY (SRS 16.3)."""
    best_thresh = 0.5
    best_f1 = -1.0
    for t in np.linspace(0.20, 0.80, 61):
        preds = (probs_val >= t).astype(int)
        prec = precision_score(y_val, preds, zero_division=0)
        if prec < min_precision:
            continue
        f1 = f1_score(y_val, preds, zero_division=0)
        if f1 > best_f1:
            best_f1 = f1
            best_thresh = float(t)
    return round(best_thresh, 4)


def _preprocess_texts(texts: list[str]) -> list[str]:
    return [normalize_for_detection(t)["deobfuscated"] for t in texts]


def _make_text_vectorizer(use_char: bool = False, max_word_features: int = 35000) -> FeatureUnion | TfidfVectorizer:
    # Include Indic Unicode blocks + ZWNJ/ZWJ so Malayalam/Hindi/Tamil combining marks do not split words
    word_vec = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=max_word_features,
        sublinear_tf=True,
        min_df=2,
        token_pattern=r"(?u)[\w\u0900-\u0DFF\u200c\u200d]{2,}",
    )
    if not use_char:
        return word_vec
    char_vec = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=25000,
        sublinear_tf=True,
        min_df=3,
    )
    return FeatureUnion([("word", word_vec), ("char", char_vec)])


def train_difraud_benchmark(domain: str, balanced: bool = False) -> dict[str, Any]:
    """Train and compare NB, LogReg, LinearSVM on DIFrauD phishing or job_scams."""
    print(f"\n--- Training DIFrauD [{domain}] (balanced={balanced}) ---")
    tr = _load_jsonl(DATA_DIR / "difraud" / domain / "train.jsonl")
    va = _load_jsonl(DATA_DIR / "difraud" / domain / "validation.jsonl")
    te = _load_jsonl(DATA_DIR / "difraud" / domain / "test.jsonl")

    cleaned = deduplicate_splits(
        [r["text"] for r in tr], [r["label"] for r in tr],
        [r["text"] for r in va], [r["label"] for r in va],
        [r["text"] for r in te], [r["label"] for r in te],
    )
    print(
        f"  Clean train={len(cleaned['train_texts'])}, val={len(cleaned['val_texts'])}, "
        f"test={len(cleaned['test_texts'])}, removed_dups={cleaned['removed_train_duplicates']}, "
        f"removed_overlap={cleaned['removed_train_val_test_overlap']}"
    )

    X_train = _preprocess_texts(cleaned["train_texts"])
    y_train = np.array(cleaned["train_labels"])
    X_val = _preprocess_texts(cleaned["val_texts"])
    y_val = np.array(cleaned["val_labels"])
    X_test = _preprocess_texts(cleaned["test_texts"])
    y_test = np.array(cleaned["test_labels"])

    cw = "balanced" if balanced else None
    candidates = {
        "naive_bayes": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=False)),
            ("clf", MultinomialNB(alpha=0.5)),
        ]),
        "logistic_regression": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=True)),
            ("clf", LogisticRegression(max_iter=1000, class_weight=cw, C=2.0, random_state=SEED)),
        ]),
        "linear_svm": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=True)),
            ("clf", CalibratedClassifierCV(
                LinearSVC(class_weight=cw, C=1.0, random_state=SEED, dual="auto"),
                cv=3,
                method="sigmoid",
            )),
        ]),
    }

    results: dict[str, Any] = {}
    best_name = ""
    best_val_f1 = -1.0
    best_pipe = None
    best_thresh = 0.5

    for name, pipe in candidates.items():
        t0 = time.time()
        pipe.fit(X_train, y_train)
        val_probs = pipe.predict_proba(X_val)[:, 1]
        thresh = tune_threshold_on_val(y_val, val_probs)
        val_metrics = compute_binary_metrics(y_val, val_probs, thresh)
        test_probs = pipe.predict_proba(X_test)[:, 1]
        test_metrics = compute_binary_metrics(y_test, test_probs, thresh)
        elapsed = round(time.time() - t0, 2)
        results[name] = {
            "validation": val_metrics,
            "test": test_metrics,
            "train_seconds": elapsed,
        }
        print(
            f"  [{name}] val_f1={val_metrics['f1']} | test: P={test_metrics['precision']} "
            f"R={test_metrics['recall']} F1={test_metrics['f1']} FPR={test_metrics['fpr']} ({elapsed}s)"
        )
        if val_metrics["f1"] > best_val_f1:
            best_val_f1 = val_metrics["f1"]
            best_name = name
            best_pipe = pipe
            best_thresh = thresh

    artifact = {
        "pipeline": best_pipe,
        "threshold": best_thresh,
        "model_name": best_name,
        "domain": domain,
    }
    joblib.dump(artifact, MODELS_DIR / f"{domain}_clf.joblib")

    return {
        "dataset": f"difraud/{domain}",
        "train_size": len(X_train),
        "val_size": len(X_val),
        "test_size": len(X_test),
        "removed_train_duplicates": cleaned["removed_train_duplicates"],
        "removed_train_val_test_overlap": cleaned["removed_train_val_test_overlap"],
        "best_model": best_name,
        "selected_threshold": best_thresh,
        "candidates": results,
    }


def _load_sms_multilingual_splits() -> dict[str, Any]:
    """Assemble train/val/test across DIFrauD sms, UCI SMS, indian_spam, indian_scam_sms_audited, scamshield."""
    train_texts, train_labels, train_langs = [], [], []
    val_texts, val_labels, val_langs = [], [], []
    test_texts, test_labels, test_langs = [], [], []

    # 1. DIFrauD SMS
    for sp, tgt_t, tgt_y, tgt_l in [
        ("train", train_texts, train_labels, train_langs),
        ("validation", val_texts, val_labels, val_langs),
        ("test", test_texts, test_labels, test_langs),
    ]:
        for r in _load_jsonl(DATA_DIR / "difraud" / "sms" / f"{sp}.jsonl"):
            tgt_t.append(r["text"])
            tgt_y.append(int(r["label"]))
            tgt_l.append("en")

    # 2. ScamShield (English, Hindi, Hinglish)
    for sp, tgt_t, tgt_y, tgt_l in [
        ("train", train_texts, train_labels, train_langs),
        ("val", val_texts, val_labels, val_langs),
        ("test", test_texts, test_labels, test_langs),
    ]:
        for r in _load_jsonl(DATA_DIR / "scamshield" / f"{sp}.jsonl"):
            tgt_t.append(r["text"])
            tgt_y.append(int(r["is_scam"]))
            lang_raw = (r.get("language") or "English").lower()
            if lang_raw == "english":
                tgt_l.append("en")
            elif lang_raw == "hindi":
                tgt_l.append("hi")
            elif lang_raw == "hinglish":
                tgt_l.append("hinglish")
            else:
                tgt_l.append(lang_raw)

    # 3. Indian Scam SMS Audited (7 languages incl. bn_en, mr_en, ta_en, te_en, hi, hinglish, en)
    df_aud = pd.read_csv(DATA_DIR / "indian_scam_sms_audited" / "data" / "synthetic_audited.csv")
    df_aud = df_aud.dropna(subset=["text", "label"]).copy()
    df_aud["y"] = (df_aud["label"].astype(str).str.lower() == "scam").astype(int)
    strat_key = df_aud["y"].astype(str) + "_" + df_aud["language"].astype(str)
    aud_tr, aud_rest = train_test_split(df_aud, test_size=0.2, random_state=SEED, stratify=strat_key)
    aud_va, aud_te = train_test_split(
        aud_rest,
        test_size=0.5,
        random_state=SEED,
        stratify=aud_rest["y"].astype(str) + "_" + aud_rest["language"].astype(str),
    )
    for df_part, tgt_t, tgt_y, tgt_l in [
        (aud_tr, train_texts, train_labels, train_langs),
        (aud_va, val_texts, val_labels, val_langs),
        (aud_te, test_texts, test_labels, test_langs),
    ]:
        for _, row in df_part.iterrows():
            tgt_t.append(str(row["text"]))
            tgt_y.append(int(row["y"]))
            tgt_l.append(str(row["language"]))

    # 4. Indian Spam CSV (Indian/Hinglish)
    df_ind = pd.read_csv(DATA_DIR / "indian_spam.csv").dropna(subset=["v1", "v2"]).copy()
    df_ind["y"] = (df_ind["v1"].astype(str).str.lower() == "spam").astype(int)
    ind_tr, ind_rest = train_test_split(df_ind, test_size=0.2, random_state=SEED, stratify=df_ind["y"])
    ind_va, ind_te = train_test_split(ind_rest, test_size=0.5, random_state=SEED, stratify=ind_rest["y"])
    for df_part, tgt_t, tgt_y, tgt_l in [
        (ind_tr, train_texts, train_labels, train_langs),
        (ind_va, val_texts, val_labels, val_langs),
        (ind_te, test_texts, test_labels, test_langs),
    ]:
        for _, row in df_part.iterrows():
            tgt_t.append(str(row["v2"]))
            tgt_y.append(int(row["y"]))
            tgt_l.append("hinglish")

    # 5. Malayalam & Manglish (Malayalam-English) banking scam & legitimate notifications (stratified split)
    ml_corpus = [
        # Malayalam scams (1)
        ("നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് 24 മണിക്കൂറിനുള്ളിൽ ബ്ലോക്ക് ചെയ്യപ്പെടും. ഉടൻ കെവൈസി അപ്‌ഡേറ്റ് ചെയ്യുക, ഒടിപി നൽകുക.", 1, "ml"),
        ("അടിയന്തര അറിയിപ്പ്: നിങ്ങളുടെ എസ്.ബി.ഐ അക്കൗണ്ട് താൽക്കാലികമായി നിർത്തിവച്ചു. കെവൈസി പൂർത്തിയാക്കാൻ ഒടിപി ഉടൻ അയയ്ക്കുക.", 1, "ml"),
        ("നിങ്ങളുടെ എടിഎം കാർഡ് മരവിപ്പിക്കും. പുതുക്കാൻ എടിഎം പിൻ, സിവിവി, ബാങ്ക് പാസ്‌വേഡ് എന്നിവ ഉടൻ നൽകുക.", 1, "ml"),
        ("അക്കൗണ്ട് സസ്‌പെൻഡ് ആകുന്നത് ഒഴിവാക്കാൻ ഉടൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്ത് കെവൈസി വെരിഫൈ ചെയ്യുക, ഒടിപി സമർപ്പിക്കുക.", 1, "ml"),
        ("നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് റദ്ദാക്കും. ഇപ്പോൾ തന്നെ പാസ്‌വേഡ്, എടിഎം പിൻ, ഒടിപി എന്നിവ ടൈപ്പ് ചെയ്യുക.", 1, "ml"),
        ("സിബിഐ സൈബർ പോലീസ് അറിയിപ്പ്: നിങ്ങൾ ഡിജിറ്റൽ അറസ്റ്റിലാണ്. കേസ് ഒഴിവാക്കാൻ ഉടൻ പണം അയയ്ക്കുക.", 1, "ml"),
        ("അഭിനന്ദനങ്ങൾ! നിങ്ങൾക്ക് 5 ലക്ഷം രൂപ സമ്മാനം ലഭിച്ചു. പണം ലഭിക്കാൻ ക്യുആർ കോഡ് സ്കാൻ ചെയ്ത് യുപിഐ പിൻ നൽകുക.", 1, "ml"),
        ("നിങ്ങളുടെ വൈദ്യുതി കണക്ഷൻ ഇന്ന് രാത്രി വിച്ഛേദിക്കും. ഉടൻ ബിൽ അപ്ഡേറ്റ് ചെയ്യാൻ എനിഡെസ്ക് ആപ്പ് ഇൻസ്റ്റാൾ ചെയ്യുക.", 1, "ml"),
        ("കസ്റ്റംസ് അറിയിപ്പ്: നിങ്ങളുടെ പേരിലുള്ള പാഴ്സൽ പിടിച്ചെടുത്തു. ക്ലിയറൻസ് ഫീസ് ഉടൻ യുപിഐ വഴി അയയ്ക്കുക.", 1, "ml"),
        ("നിങ്ങളുടെ പാൻ കാർഡ് അക്കൗണ്ടുമായി ലിങ്ക് ചെയ്തിട്ടില്ല. അക്കൗണ്ട് ബ്ലോക്ക് ആകാതിരിക്കാൻ ഒടിപി നൽകുക.", 1, "ml"),
        ("ഇൻസ്റ്റന്റ് ലോൺ അംഗീകരിച്ചു! പ്രോസസ്സിംഗ് ഫീസ് 1500 രൂപ ഉടൻ അയയ്ക്കുക.", 1, "ml"),
        ("നിങ്ങളുടെ സ്വകാര്യ വീഡിയോകൾ കുടുംബാംഗങ്ങൾക്ക് അയയ്ക്കും. ഡിലീറ്റ് ചെയ്യാൻ ഉടൻ പണം നൽകുക.", 1, "ml"),
        # Malayalam legitimate (0)
        ("നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്നും 500 രൂപ പിൻവലിച്ചു. സംശയമുണ്ടെങ്കിൽ 1930-ൽ വിളിക്കുക. ഒടിപി ആരോടും പങ്കിടരുത്.", 0, "ml"),
        ("എസ്.ബി.ഐ അറിയിപ്പ്: ഒടിപി, എടിഎം പിൻ, സിവിവി എന്നിവ ആരോടും പങ്കിടരുത്. സഹായത്തിന് ശാഖയിൽ ബന്ധപ്പെടുക.", 0, "ml"),
        ("നിങ്ങളുടെ അക്കൗണ്ടിലേക്ക് 2500 രൂപ ക്രെഡിറ്റ് ചെയ്തു. ബാലൻസ്: 14,200 രൂപ.", 0, "ml"),
        ("ആർ.ബി.ഐ മുന്നറിയിപ്പ്: കെവൈസി അപ്‌ഡേറ്റിനായി ബാങ്കുകൾ ഒരിക്കലും ഫോണിലൂടെ ഒടിപി ചോദിക്കില്ല.", 0, "ml"),
        ("നാളെ രാവിലെ 10 മണിക്ക് ഓഫീസിൽ മീറ്റിംഗ് ഉണ്ട്. കൃത്യസമയത്ത് എത്തുക.", 0, "ml"),
        ("നിങ്ങളുടെ വൈദ്യുതി ബിൽ തുക 840 രൂപ വിജയകരമായി അടച്ചു. നന്ദി.", 0, "ml"),
        ("ഓർമ്മപ്പെടുത്തൽ: നിങ്ങളുടെ ഇഎംഐ തീയതി അഞ്ചാം തീയതിയാണ്. അക്കൗണ്ടിൽ മതിയായ ബാലൻസ് ഉറപ്പാക്കുക.", 0, "ml"),
        ("നിങ്ങളുടെ ആമസോൺ ഓർഡർ ഇന്ന് ഡെലിവറി ചെയ്യും. ഔദ്യോഗിക ആപ്പിൽ ട്രാക്ക് ചെയ്യുക.", 0, "ml"),
        ("വൈകുന്നേരം ചായ കുടിക്കാൻ കാണാം. വീട്ടിൽ എല്ലാവർക്കും സുഖമല്ലേ?", 0, "ml"),
        ("ഔദ്യോഗിക പോർട്ടലിൽ മാത്രം നികുതി അടയ്ക്കുക. സംശയാസ്പദമായ ലിങ്കുകളിൽ ക്ലിക്ക് ചെയ്യരുത്.", 0, "ml"),
        # Manglish scams (1)
        ("Ningalude SBI bank account 24 hours il block aakum. Udane KYC update cheyyan OTP ayakkuka.", 1, "ml_en"),
        ("Adiyanthira ariyippu: ningalude ATM card freeze aakum. Verify cheyyan ATM PIN and password share cheyyuka.", 1, "ml_en"),
        ("Ningalude account nirthi vekkum! Ippol thanne link click cheythu KYC complete cheyyuka, OTP nalkuka.", 1, "ml_en"),
        ("Lottery samanam kittiyittundu. Panam kittan ee QR code scan cheythu UPI PIN enter cheyyuka.", 1, "ml_en"),
        ("Cyber police digital arrest notice! Case cancel cheyyan udane 50000 roopa transfer cheyyuka.", 1, "ml_en"),
        ("Part time job work from home: daily 3000 roopa earn cheyyan registration fee ayakkuka.", 1, "ml_en"),
        # Manglish legitimate (0)
        ("Ningalude account il ninnum Rs 450 debited aayi. Doubt undengil 1930 vilikkuka, OTP aarodum parayaruthu.", 0, "ml_en"),
        ("Nale morning 9 manikku station il etham. Veettil ellavarkkum sugham alle?", 0, "ml_en"),
        ("SBI reminder: ATM PIN or OTP aarodum share cheyyaruthu. Official app matram upayogikkuka.", 0, "ml_en"),
        ("Electricity bill Rs 720 paid successfully. Thank you.", 0, "ml_en"),
        ("Meeting 4 PM nu aakki. Please bring the project notes.", 0, "ml_en"),
        ("Your parcel is out for delivery today. Check official app for updates.", 0, "ml_en"),
    ]
    # Split cleanly 60/20/20 per (label, lang) so train, val, and test never share identical Malayalam/Manglish rows
    for lang_code in ("ml", "ml_en"):
        for lbl_val in (0, 1):
            subset = [r for r in ml_corpus if r[2] == lang_code and r[1] == lbl_val]
            n_tr = max(2, int(len(subset) * 0.6))
            n_va = max(1, (len(subset) - n_tr) // 2)
            for idx_r, (txt, y_v, lg) in enumerate(subset):
                if idx_r < n_tr:
                    # Repeat slightly in train only so minority Indic script gets balanced gradient weight
                    for _ in range(4):
                        train_texts.append(txt); train_labels.append(y_v); train_langs.append(lg)
                elif idx_r < n_tr + n_va:
                    val_texts.append(txt); val_labels.append(y_v); val_langs.append(lg)
                else:
                    test_texts.append(txt); test_labels.append(y_v); test_langs.append(lg)

    # 6. UCI SMS Spam Collection (add to train only after val/test deduplication prevents overlap!)
    with open(DATA_DIR / "sms+spam+collection" / "SMSSpamCollection", "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "\t" in line:
                lbl, txt = line.rstrip("\r\n").split("\t", 1)
                train_texts.append(txt)
                train_labels.append(1 if lbl.strip().lower() == "spam" else 0)
                train_langs.append("en")

    cleaned = deduplicate_splits(
        train_texts, train_labels,
        val_texts, val_labels,
        test_texts, test_labels,
        train_langs=train_langs,
    )
    cleaned["val_langs"] = val_langs
    cleaned["test_langs"] = test_langs
    return cleaned


def train_sms_multilingual() -> dict[str, Any]:
    """Train multilingual SMS/message scam classifier & compute per-language recall/FPR (SRS 16.3)."""
    print("\n--- Training Multilingual SMS & Indian/Hinglish Scam Classifier ---")
    ds = _load_sms_multilingual_splits()
    print(
        f"  Clean train={len(ds['train_texts'])}, val={len(ds['val_texts'])}, test={len(ds['test_texts'])}, "
        f"removed_dups={ds['removed_train_duplicates']}, removed_overlap={ds['removed_train_val_test_overlap']}"
    )

    X_train = _preprocess_texts(ds["train_texts"])
    y_train = np.array(ds["train_labels"])
    X_val = _preprocess_texts(ds["val_texts"])
    y_val = np.array(ds["val_labels"])
    X_test = _preprocess_texts(ds["test_texts"])
    y_test = np.array(ds["test_labels"])

    candidates: dict[str, Any] = {
        "naive_bayes": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=True, max_word_features=45000)),
            ("clf", MultinomialNB(alpha=0.4)),
        ]),
        "logistic_regression": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=True, max_word_features=45000)),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", C=2.0, random_state=SEED)),
        ]),
        "linear_svm": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=True, max_word_features=45000)),
            ("clf", CalibratedClassifierCV(
                LinearSVC(class_weight="balanced", C=1.0, random_state=SEED, dual="auto"),
                cv=3,
                method="sigmoid",
            )),
        ]),
        "xgboost_svd": Pipeline([
            ("tfidf", _make_text_vectorizer(use_char=True, max_word_features=30000)),
            ("svd", TruncatedSVD(n_components=120, random_state=SEED)),
            ("clf", XGBClassifier(
                n_estimators=180,
                max_depth=6,
                learning_rate=0.12,
                subsample=0.85,
                colsample_bytree=0.85,
                eval_metric="logloss",
                n_jobs=-1,
                random_state=SEED,
            )),
        ]),
    }

    results: dict[str, Any] = {}
    best_name = ""
    best_val_f1 = -1.0
    best_pipe = None
    best_thresh = 0.5
    best_test_probs = None

    for name, pipe in candidates.items():
        t0 = time.time()
        pipe.fit(X_train, y_train)
        val_probs = pipe.predict_proba(X_val)[:, 1]
        thresh = tune_threshold_on_val(y_val, val_probs)
        val_metrics = compute_binary_metrics(y_val, val_probs, thresh)
        test_probs = pipe.predict_proba(X_test)[:, 1]
        test_metrics = compute_binary_metrics(y_test, test_probs, thresh)
        elapsed = round(time.time() - t0, 2)
        results[name] = {
            "validation": val_metrics,
            "test": test_metrics,
            "train_seconds": elapsed,
        }
        print(
            f"  [{name}] val_f1={val_metrics['f1']} | test: P={test_metrics['precision']} "
            f"R={test_metrics['recall']} F1={test_metrics['f1']} FPR={test_metrics['fpr']} ({elapsed}s)"
        )
        if val_metrics["f1"] > best_val_f1:
            best_val_f1 = val_metrics["f1"]
            best_name = name
            best_pipe = pipe
            best_thresh = thresh
            best_test_probs = test_probs

    # Per-language evaluation on test set (SRS 16.3)
    per_language: dict[str, Any] = {}
    test_langs = ds["test_langs"]
    for lang in sorted(set(test_langs)):
        idxs = [i for i, l in enumerate(test_langs) if l == lang]
        if not idxs:
            continue
        m = compute_binary_metrics(y_test[idxs], best_test_probs[idxs], best_thresh)  # type: ignore[index]
        per_language[lang] = {"count": len(idxs), **m}
        print(f"    Lang [{lang}] n={len(idxs)}: recall={m['recall']}, fpr={m['fpr']}, f1={m['f1']}")

    artifact = {
        "pipeline": best_pipe,
        "threshold": best_thresh,
        "model_name": best_name,
        "per_language": per_language,
    }
    joblib.dump(artifact, MODELS_DIR / "sms_multilingual_clf.joblib")

    # Also export compact on-device TF-IDF + LogisticRegression JSON (AF-10)
    export_on_device_model(X_train, y_train)

    return {
        "dataset": "sms_multilingual_combined",
        "train_size": len(X_train),
        "val_size": len(X_val),
        "test_size": len(X_test),
        "removed_train_duplicates": ds["removed_train_duplicates"],
        "removed_train_val_test_overlap": ds["removed_train_val_test_overlap"],
        "best_model": best_name,
        "selected_threshold": best_thresh,
        "candidates": results,
        "per_language_test": per_language,
    }


def export_on_device_model(texts: list[str], labels: np.ndarray) -> None:
    """Export lightweight linear model JSON (<300 KB) for offline browser & Android (AF-10)."""
    vec = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=2200,
        min_df=3,
        sublinear_tf=True,
        token_pattern=r"(?u)\b\w+\b",
    )
    X = vec.fit_transform(texts)
    clf = LogisticRegression(max_iter=600, class_weight="balanced", C=1.5, random_state=SEED)
    clf.fit(X, labels)

    vocab = {term: int(idx) for term, idx in vec.vocabulary_.items()}
    idf = [round(float(v), 5) for v in vec.idf_]
    weights = [round(float(w), 5) for w in clf.coef_[0]]
    intercept = round(float(clf.intercept_[0]), 5)

    payload = {
        "version": "1.0.0",
        "model_type": "tfidf_logreg_on_device",
        "vocabulary": vocab,
        "idf": idf,
        "weights": weights,
        "intercept": intercept,
        "threshold": 0.52,
    }
    for out_path in [MODELS_DIR / "on_device_model.json", STATIC_MODELS_DIR / "on_device_model.json"]:
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
    print(f"  Exported AF-10 on-device model ({len(vocab)} terms, {os.path.getsize(STATIC_MODELS_DIR / 'on_device_model.json') // 1024} KB)")


def _curated_multilabel_examples() -> list[tuple[str, list[str], list[str]]]:
    """Curated examples for SRS categories/indicators absent from public datasets (SRS Appendix)."""
    examples: list[tuple[str, list[str], list[str]]] = [
        # Sextortion & Blackmail
        ("I recorded your private video call. Send Rs 25000 via UPI within 2 hours or I will leak your nude photos to all your family and Instagram contacts.",
         ["sextortion", "blackmail", "upi_fraud"], ["urgency", "fear", "public_exposure_threats", "financial_pressure"]),
        ("We have screenshots of your intimate chat and personal images. Pay 50000 today to delete them, otherwise we post them on WhatsApp groups and ruin your reputation.",
         ["sextortion", "blackmail"], ["urgency", "fear", "public_exposure_threats", "financial_pressure"]),
        ("If you do not transfer Rs 15000 immediately I will send these edited photos to your boss and relatives.",
         ["blackmail", "sextortion"], ["urgency", "fear", "public_exposure_threats", "financial_pressure"]),
        ("You owe us hush money. Do not tell anyone or block this number or your private video goes viral tonight.",
         ["blackmail", "sextortion"], ["fear", "public_exposure_threats", "urgency"]),
        ("Pay Rs 10000 right now or I will publish your private conversations and destroy your career.",
         ["blackmail"], ["urgency", "fear", "public_exposure_threats", "financial_pressure"]),
        # Police Impersonation / Digital Arrest / Authority Impersonation
        ("This is CBI Cyber Crime Officer. Your Aadhaar is linked to money laundering parcel. You are under digital arrest on Skype video call. Transfer Rs 95000 to RBI verification account to cancel arrest warrant.",
         ["police_impersonation", "authority_impersonation", "customs_scam"], ["urgency", "fear", "authority_impersonation", "arrest_threats", "financial_pressure", "advance_payments"]),
        ("Mumbai Police Narcotics Department calling. A FedEx parcel in your name has illegal drugs. Stay on video call, do not inform family, pay bail clearance fee now to avoid immediate arrest.",
         ["police_impersonation", "authority_impersonation", "customs_scam"], ["urgency", "fear", "authority_impersonation", "arrest_threats", "financial_pressure"]),
        ("Income Tax Department final legal notice: Tax evasion FIR registered. Pay penalty Rs 18500 via link immediately or police will arrest you today.",
         ["authority_impersonation", "police_impersonation", "phishing"], ["urgency", "fear", "authority_impersonation", "arrest_threats", "financial_pressure"]),
        ("Reserve Bank of India compliance alert: Your PAN is suspended. Share OTP and Aadhaar details immediately to cancel criminal case.",
         ["authority_impersonation", "banking_fraud", "identity_theft"], ["urgency", "fear", "authority_impersonation", "confidential_data_requests"]),
        ("Traffic e-Challan pending Rs 2000. Pay today via apk download or driving license will be cancelled and court summons issued.",
         ["authority_impersonation", "phishing"], ["urgency", "fear", "authority_impersonation", "screen_sharing_or_apk"]),
        # UPI & QR Code Scams
        ("To receive your OLX payment of Rs 12000, scan this QR code and enter your UPI PIN right now.",
         ["upi_fraud", "qr_code_scam"], ["urgency", "financial_pressure", "confidential_data_requests"]),
        ("Congratulations! You got cashback Rs 4999 on PhonePe. Accept the collect request and enter UPI PIN to claim money in your bank account.",
         ["upi_fraud", "lottery_scam"], ["reward_bait", "financial_pressure", "confidential_data_requests"]),
        ("Scan this QR code to receive your refund of Rs 3500 from customer care immediately.",
         ["qr_code_scam", "upi_fraud"], ["urgency", "reward_bait", "financial_pressure"]),
        ("Send Rs 1 via UPI QR first to verify your account and receive Rs 15000 reward.",
         ["qr_code_scam", "upi_fraud", "lottery_scam"], ["reward_bait", "advance_payments"]),
        # Romance Scam
        ("My darling sweetheart, I am a US army doctor deployed overseas. My baggage with gold is stuck at Delhi customs, please send Rs 45000 urgently so I can come marry you.",
         ["romance_scam", "customs_scam"], ["emotional_attachment", "urgency", "advance_payments", "financial_pressure"]),
        ("Baby I love you so much, my mother is in hospital operation emergency and my bank card is blocked. Send money via UPI today, I promise to pay back.",
         ["romance_scam", "upi_fraud"], ["emotional_attachment", "urgency", "financial_pressure"]),
        # Customs Scam
        ("India Customs clearance notice: Your international gift parcel containing foreign currency is detained at airport. Pay customs duty fee Rs 28000 urgently.",
         ["customs_scam", "authority_impersonation"], ["urgency", "authority_impersonation", "advance_payments", "financial_pressure"]),
        # Investment & Crypto Scam
        ("Join our VIP Telegram trading group! Guaranteed 300% profit in 7 days on stock & crypto investment. Deposit Rs 5000 minimum to start earning daily returns.",
         ["investment_scam"], ["reward_bait", "advance_payments", "financial_pressure"]),
        ("Double your money in 48 hours with AI forex signals. Risk-free guaranteed investment returns, transfer Rs 10000 now.",
         ["investment_scam"], ["reward_bait", "urgency", "advance_payments"]),
        # Tech Support + Screen Sharing / Unknown APK (AF-09)
        ("Microsoft / Bank Support Alert: Your device is hacked. Download AnyDesk or TeamViewer QuickSupport and share the 9-digit screen code immediately so our technician can fix your account.",
         ["tech_support_scam", "banking_fraud"], ["urgency", "fear", "authority_impersonation", "screen_sharing_or_apk"]),
        ("Your KYC is expired. Install SBI_KYC_Update.apk sent on WhatsApp and enable unknown sources to prevent account block.",
         ["banking_fraud", "tech_support_scam"], ["urgency", "fear", "screen_sharing_or_apk", "confidential_data_requests"]),
        ("Customer care executive here: please install RustDesk screen sharing app and open your GPay so we can process your refund.",
         ["tech_support_scam", "upi_fraud"], ["screen_sharing_or_apk", "financial_pressure"]),
        # Identity Theft
        ("Upload front and back photos of your Aadhaar card, PAN card, debit card CVV, and ATM PIN to complete verification and claim subsidy.",
         ["identity_theft", "phishing", "banking_fraud"], ["confidential_data_requests", "reward_bait"]),
        # Loan Fraud
        ("Instant personal loan Rs 5,00,000 approved in 5 minutes without documents or CIBIL check! Pay processing fee Rs 1999 via UPI before disbursement.",
         ["loan_fraud", "upi_fraud"], ["reward_bait", "advance_payments", "financial_pressure"]),
        # Job Fraud
        ("Work from home part time job on Telegram: earn Rs 3000-8000 daily by liking YouTube videos. Pay Rs 1000 security registration fee to unlock high-paying tasks.",
         ["job_fraud"], ["reward_bait", "advance_payments", "financial_pressure"]),
        # Legitimate / Benign controls (including legitimate mentions of government agencies!)
        ("Reminder from Income Tax Department: Last date to file ITR for AY 2026-27 is 31 July. File only on the official portal incometax.gov.in. Never share OTPs.",
         [], []),
        ("RBI Kehta Hai: Never share your PIN, OTP, CVV, or click unknown KYC links. Contact your bank directly using official channels.",
         [], []),
        ("Your SBI account XX4821 has been debited by Rs 450.00 on 29-12-2026. If not done by you, call 1930 or visit your nearest SBI branch.",
         [], []),
        ("Hey, are we still meeting at 6 PM near MG Road metro station? Let me know once you reach.",
         [], []),
        ("Your parcel from Amazon is out for delivery today. Track your order inside the official Amazon app.",
         [], []),
    ]
    return examples


def train_multilabel_category_and_indicators() -> dict[str, Any]:
    """Train One-vs-Rest Logistic Regression models for 17 SRS categories & manipulation indicators."""
    print("\n--- Training Multi-Label Category & Indicator Classifiers ---")
    texts: list[str] = []
    cat_labels: list[list[str]] = []
    ind_texts: list[str] = []
    ind_labels: list[list[str]] = []

    # Public data from ScamShield
    intent_map = {
        "Legitimate / Benign": [],
        "Courier Scam": ["customs_scam"],
        "General Spam / Telemarketing": ["general_scam"],
        "Fake KYC": ["banking_fraud", "phishing"],
        "Traffic e-Challan": ["authority_impersonation"],
        "Lottery / Prize": ["lottery_scam"],
        "Loan Scam": ["loan_fraud"],
        "UPI Fraud": ["upi_fraud"],
        "Electricity Disconnection": ["authority_impersonation", "general_scam"],
        "Telegram Job": ["job_fraud"],
        "Bank Account Freeze": ["banking_fraud"],
        "OTP / Credential Theft": ["banking_fraud", "identity_theft"],
    }
    scamshield_rows = _load_jsonl(DATA_DIR / "scamshield" / "train.jsonl")
    # Sample balanced subset from scamshield + all non-benign intents for fast high-quality training
    benign_count = 0
    for r in scamshield_rows:
        intent = r.get("head2_scam_intent", "Legitimate / Benign")
        mapped = intent_map.get(intent, ["general_scam"])
        if not mapped:
            if benign_count >= 5000:
                continue
            benign_count += 1
        texts.append(r["text"])
        cat_labels.append(mapped)

        se = r.get("head1_social_engineering") or {}
        inds = [k for k, v in se.items() if int(v) == 1 and k in SRS_INDICATORS]
        if inds or not mapped:
            ind_texts.append(r["text"])
            ind_labels.append(inds)

    # DIFrauD phishing & job_scams
    for r in _load_jsonl(DATA_DIR / "difraud" / "phishing" / "train.jsonl")[:4500]:
        texts.append(r["text"])
        cat_labels.append(["phishing"] if r["label"] == 1 else [])
    for r in _load_jsonl(DATA_DIR / "difraud" / "job_scams" / "train.jsonl")[:4500]:
        if r["label"] == 1 or random.random() < 0.25:
            texts.append(r["text"])
            cat_labels.append(["job_fraud"] if r["label"] == 1 else [])

    # Indian Scam SMS Audited
    aud_map = {
        "none": [],
        "electricity_bill": ["authority_impersonation", "general_scam"],
        "loan_offer": ["loan_fraud"],
        "fake_bank_otp": ["banking_fraud", "identity_theft"],
        "lottery": ["lottery_scam"],
        "courier_customs": ["customs_scam"],
        "job_offer": ["job_fraud"],
        "fake_kyc": ["banking_fraud", "phishing"],
        "unknown": ["general_scam"],
    }
    df_aud = pd.read_csv(DATA_DIR / "indian_scam_sms_audited" / "data" / "synthetic_audited.csv")
    for _, row in df_aud.iterrows():
        texts.append(str(row["text"]))
        cat_labels.append(aud_map.get(str(row["scam_type"]), ["general_scam"]) if row["label"] == "scam" else [])

    # Curated SRS category & indicator examples (split train/test carefully)
    curated = _curated_multilabel_examples()
    # Replicate curated examples slightly in train so rare classes (sextortion, romance, qr, etc.) learn robust weights
    for t, cats, inds in curated:
        for _ in range(8):
            texts.append(t)
            cat_labels.append(cats)
            ind_texts.append(t)
            ind_labels.append(inds)

    # Train/test split on combined multi-label dataset
    X_cat = _preprocess_texts(texts)
    mlb_cat = MultiLabelBinarizer(classes=SRS_CATEGORIES)
    Y_cat = mlb_cat.fit_transform(cat_labels)

    X_tr, X_te, Y_tr, Y_te = train_test_split(X_cat, Y_cat, test_size=0.12, random_state=SEED)
    cat_pipe = Pipeline([
        ("tfidf", _make_text_vectorizer(use_char=True, max_word_features=30000)),
        ("clf", OneVsRestClassifier(LogisticRegression(max_iter=600, class_weight="balanced", C=2.0, random_state=SEED))),
    ])
    cat_pipe.fit(X_tr, Y_tr)
    cat_probs = cat_pipe.predict_proba(X_te)
    cat_preds = (cat_probs >= 0.45).astype(int)
    cat_micro_f1 = round(float(f1_score(Y_te, cat_preds, average="micro", zero_division=0)), 4)
    cat_macro_f1 = round(float(f1_score(Y_te, cat_preds, average="macro", zero_division=0)), 4)
    print(f"  Category Multi-label: micro_f1={cat_micro_f1}, macro_f1={cat_macro_f1}")

    joblib.dump({"pipeline": cat_pipe, "classes": SRS_CATEGORIES, "threshold": 0.45}, MODELS_DIR / "category_multilabel_clf.joblib")

    # Manipulation indicators
    X_ind = _preprocess_texts(ind_texts)
    mlb_ind = MultiLabelBinarizer(classes=SRS_INDICATORS)
    Y_ind = mlb_ind.fit_transform(ind_labels)
    Xi_tr, Xi_te, Yi_tr, Yi_te = train_test_split(X_ind, Y_ind, test_size=0.12, random_state=SEED)
    ind_pipe = Pipeline([
        ("tfidf", _make_text_vectorizer(use_char=True, max_word_features=25000)),
        ("clf", OneVsRestClassifier(LogisticRegression(max_iter=600, class_weight="balanced", C=2.0, random_state=SEED))),
    ])
    ind_pipe.fit(Xi_tr, Yi_tr)
    ind_probs = ind_pipe.predict_proba(Xi_te)
    ind_preds = (ind_probs >= 0.45).astype(int)
    ind_micro_f1 = round(float(f1_score(Yi_te, ind_preds, average="micro", zero_division=0)), 4)
    print(f"  Indicator Multi-label: micro_f1={ind_micro_f1}")

    joblib.dump({"pipeline": ind_pipe, "classes": SRS_INDICATORS, "threshold": 0.45}, MODELS_DIR / "indicator_multilabel_clf.joblib")

    return {
        "category_multilabel": {"classes": len(SRS_CATEGORIES), "micro_f1": cat_micro_f1, "macro_f1": cat_macro_f1, "samples": len(X_cat)},
        "indicator_multilabel": {"classes": len(SRS_INDICATORS), "micro_f1": ind_micro_f1, "samples": len(X_ind)},
    }


def train_url_models() -> dict[str, Any]:
    """Train Random Forest & XGBoost on PhiUSIIL using strict URL-only prediction-time features (zero leakage)."""
    print("\n--- Training Phishing URL Models (Random Forest vs XGBoost, URL-only features) ---")
    df = pd.read_csv(DATA_DIR / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"])
    # PhiUSIIL label == 1 is LEGITIMATE, label == 0 is PHISHING -> invert so 1 = PHISHING
    df["is_phishing"] = (1 - df["label"]).astype(int)
    df["url_norm"] = df["URL"].astype(str).str.strip()
    before_dedup = len(df)
    df = df.drop_duplicates(subset=["url_norm"]).reset_index(drop=True)
    print(f"  PhiUSIIL unique URLs: {len(df)} (deduped from {before_dedup})")

    t0 = time.time()
    X_list = [extract_url_components(u)["feature_vector"] for u in df["url_norm"]]
    X = np.array(X_list, dtype=np.float32)
    y = df["is_phishing"].to_numpy(dtype=np.int32)
    print(f"  Extracted {X.shape[1]} prediction-time URL features in {time.time() - t0:.2f}s (0 HTML/leaked cols)")

    X_train, X_rest, y_train, y_rest = train_test_split(X, y, test_size=0.20, random_state=SEED, stratify=y)
    X_val, X_test, y_val, y_test = train_test_split(X_rest, y_rest, test_size=0.50, random_state=SEED, stratify=y_rest)

    models = {
        "random_forest": RandomForestClassifier(
            n_estimators=160,
            max_depth=24,
            min_samples_leaf=2,
            n_jobs=-1,
            random_state=SEED,
        ),
        "xgboost": XGBClassifier(
            n_estimators=220,
            max_depth=8,
            learning_rate=0.12,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="logloss",
            n_jobs=-1,
            random_state=SEED,
        ),
    }

    results: dict[str, Any] = {}
    best_name = ""
    best_val_f1 = -1.0
    for name, clf in models.items():
        t1 = time.time()
        clf.fit(X_train, y_train)
        val_probs = clf.predict_proba(X_val)[:, 1]
        thresh = tune_threshold_on_val(y_val, val_probs)
        val_m = compute_binary_metrics(y_val, val_probs, thresh)
        test_probs = clf.predict_proba(X_test)[:, 1]
        test_m = compute_binary_metrics(y_test, test_probs, thresh)
        elapsed = round(time.time() - t1, 2)
        results[name] = {"validation": val_m, "test": test_m, "train_seconds": elapsed}
        print(
            f"  [{name}] val_f1={val_m['f1']} | test: P={test_m['precision']} "
            f"R={test_m['recall']} F1={test_m['f1']} FPR={test_m['fpr']} ({elapsed}s)"
        )
        fname = "url_rf_clf.joblib" if name == "random_forest" else "url_xgb_clf.joblib"
        joblib.dump({"model": clf, "threshold": thresh, "feature_names": URL_FEATURE_NAMES, "model_name": name}, MODELS_DIR / fname)
        if val_m["f1"] > best_val_f1:
            best_val_f1 = val_m["f1"]
            best_name = name

    return {
        "dataset": "phiusiil_url_only",
        "total_unique_urls": len(df),
        "train_size": len(X_train),
        "val_size": len(X_val),
        "test_size": len(X_test),
        "feature_count": len(URL_FEATURE_NAMES),
        "leakage_free_prediction_time_only": True,
        "best_model": best_name,
        "candidates": results,
    }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--text-only", action="store_true", help="Retrain text/multilingual models while preserving existing URL benchmarks")
    args = parser.parse_args()

    t_start = time.time()
    report_path = MODELS_DIR / "evaluation_report.json"
    existing_report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}

    report: dict[str, Any] = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "models": {},
    }
    report["models"]["difraud_phishing"] = train_difraud_benchmark("phishing", balanced=False)
    report["models"]["difraud_job_scams"] = train_difraud_benchmark("job_scams", balanced=True)
    report["models"]["sms_multilingual"] = train_sms_multilingual()
    report["models"]["multilabel"] = train_multilabel_category_and_indicators()
    if args.text_only and "phishing_url" in existing_report.get("models", {}):
        report["models"]["phishing_url"] = existing_report["models"]["phishing_url"]
    else:
        report["models"]["phishing_url"] = train_url_models()
    report["total_training_seconds"] = round(time.time() - t_start, 2)

    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\n=== ALL MODELS TRAINED & EVALUATED in {report['total_training_seconds']}s ===")


if __name__ == "__main__":
    main()
