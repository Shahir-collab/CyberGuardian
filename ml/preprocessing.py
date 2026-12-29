"""Text normalization, adversarial de-obfuscation (AF-11), and 8-language + code-mixed detection."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Any

# Zero-width and invisible formatting characters often abused to evade keyword/ML filters.
# Note: \u200c (ZWNJ) and \u200d (ZWJ) are legitimate orthography in Malayalam, Bengali, Hindi,
# Tamil, Kannada, Telugu, Marathi and are preserved whenever adjacent to Indic characters.
ALWAYS_STRIP_ZERO_WIDTH_RE = re.compile(
    "[\u200b\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u034f\u061c]"
)
NON_INDIC_JOINER_RE = re.compile(r"(?<![\u0900-\u0DFF])[\u200c\u200d]+(?![\u0900-\u0DFF])")

# Common Cyrillic / Greek / mathematical lookalike homoglyph mapping to ASCII equivalents
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a", "\u0410": "A",
    "\u0435": "e", "\u0415": "E",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0445": "x", "\u0425": "X",
    "\u0443": "y", "\u0423": "Y",
    "\u0456": "i", "\u0406": "I",
    "\u0458": "j", "\u0408": "J",
    "\u043a": "k", "\u041a": "K",
    "\u043c": "m", "\u041c": "M",
    "\u0442": "t", "\u0422": "T",
    "\u0412": "B", "\u041d": "H",
    "\u04bb": "h",
    "\u03b1": "a", "\u0391": "A",
    "\u03b5": "e", "\u0395": "E",
    "\u03bf": "o", "\u039f": "O",
    "\u03c1": "p", "\u03a1": "P",
    "\u03b9": "i", "\u0399": "I",
    "\u03ba": "k", "\u039a": "K",
    "\u03c4": "t", "\u03a4": "T",
    "\u03c7": "x", "\u03a7": "X",
    "\u0392": "B", "\u039c": "M", "\u039d": "N", "\u0397": "H", "\u0396": "Z",
    "\u0131": "i",
}

LEET_TOKEN_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})

OBFUSCATED_ACRONYM_RE = re.compile(
    r"\b([a-zA-Z0-9])(?:[\.\-_*|/\\ ]{1,2}([a-zA-Z0-9])){2,8}\b"
)

# Shared punctuation across Indic scripts (e.g., Danda U+0964 / Double Danda U+0965) must not misclassify Bengali as Devanagari
SHARED_INDIC_PUNCT = {0x0964, 0x0965}

SCRIPT_RANGES = {
    "ml": (0x0D00, 0x0D7F),  # Malayalam
    "hi": (0x0900, 0x097F),  # Devanagari (Hindi / Marathi)
    "ta": (0x0B80, 0x0BFF),  # Tamil
    "kn": (0x0C80, 0x0CFF),  # Kannada
    "te": (0x0C00, 0x0C7F),  # Telugu
    "bn": (0x0980, 0x09FF),  # Bengali
}

MARATHI_MARKERS = {"आहे", "तुमचे", "तुम्ही", "करा", "खाते", "बँक", "त्वरित", "पैसे", "नाही", "काय", "कृपया", "पाठवा", "हवे"}

ROMANIZED_MARKERS: dict[str, set[str]] = {
    "hinglish": {
        "aapka", "aapke", "khata", "khaata", "turant", "abhi", "paisa", "paise",
        "bhejo", "bheje", "karo", "kijiye", "karein", "band", "bandh", "bijli",
        "chalan", "challan", "namaste", "kripya", "kripaya", "samapt",
        "ho jayega", "jayega", "karna", "milega", "jeeta", "jeete", "inaam",
        "otp batao", "pin dalo", "beta", "papa", "mummy", "bhai", "arey", "yaar",
    },
    "ml_en": {
        "ningalude", "panam", "ayakkuka", "udane", "nirthi", "vilikkuka",
        "kittum", "thuka", "nanni", "sugham", "cheyyuka", "cheyyan", "aakum",
        "vekkum", "kodukkuka", "parayuka", "ippol", "adiyanthira", "parayaruthu",
    },
    "bn_en": {
        "apnar", "taka", "bondho", "korun", "din", "pathan", "ekhoni", "joruri",
        "doya", "kore", "jaben", "paben", "khata", "linke", "click korun",
        "share korben na", "satorkobarta", "hoyeche", "hobe",
    },
    "ta_en": {
        "ungal", "panam", "anuppungal", "udane", "udhavigal", "kanakku",
        "mudakkapadum", "seyyungal", "kidaikkum", "avasaram", "sollungal",
        "pagira vendam",
    },
    "kn_en": {
        "nimma", "khate", "hana", "kaluhisi", "taksana", "madi", "aaguttade",
        "kodi", "dayavittu", "turthu", "echcharike", "hanchikollabedi",
    },
    "te_en": {
        "mee", "khata", "dabbu", "pampandi", "ventane", "cheyandi",
        "avuthundi", "ivvandi", "dayachesi", "hecharika", "cheppavaddhu",
    },
    "mr_en": {
        "tumche", "khate", "paise", "pathva", "tvarit", "kara", "hoil",
        "krupaya", "band hoil", "naka", "sangoo naka",
    },
}

ROMANIZED_NAMES = {
    "hinglish": "Hinglish (Hindi-English)",
    "ml_en": "Manglish (Malayalam-English)",
    "bn_en": "Banglish (Bengali-English)",
    "ta_en": "Tanglish (Tamil-English)",
    "kn_en": "Kanglish (Kannada-English)",
    "te_en": "Tenglish (Telugu-English)",
    "mr_en": "Marathi-English",
}

SUPPORTED_LANGUAGE_CODES = {"en", "hi", "ml", "ta", "bn", "kn", "te", "mr"} | set(ROMANIZED_NAMES.keys())


def strip_zero_width(text: str) -> tuple[str, int]:
    """Remove suspicious invisible/zero-width chars while preserving valid Indic ZWNJ/ZWJ."""
    if not text:
        return "", 0
    cleaned, count1 = ALWAYS_STRIP_ZERO_WIDTH_RE.subn("", text)
    cleaned, count2 = NON_INDIC_JOINER_RE.subn("", cleaned)
    return cleaned, count1 + count2


def replace_homoglyphs(text: str) -> tuple[str, int]:
    """Replace Cyrillic/Greek lookalike homoglyphs with ASCII equivalents."""
    if not text:
        return "", 0
    count = 0
    out = []
    for ch in text:
        rep = HOMOGLYPH_MAP.get(ch)
        if rep is not None:
            out.append(rep)
            count += 1
        else:
            out.append(ch)
    return "".join(out), count


def _collapse_spaced_acronyms(match: re.Match[str]) -> str:
    """Collapse obfuscated tokens like 'k.y.c' or 'o t p' when short segments look disguised."""
    raw = match.group(0)
    compact = re.sub(r"[\.\-_*|/\\ ]+", "", raw)
    parts = re.split(r"[\.\-_*|/\\ ]+", raw)
    if all(len(p) == 1 for p in parts) and 3 <= len(compact) <= 9:
        return compact
    return raw


def deobfuscate_leetspeak(text: str) -> tuple[str, int]:
    """Normalize disguised leetspeak words (e.g., 0TP -> otp, b@nk -> bank, k.y.c -> kyc)."""
    collapsed = OBFUSCATED_ACRONYM_RE.sub(_collapse_spaced_acronyms, text)
    tokens = re.findall(r"[A-Za-z0-9@!$]+|[^A-Za-z0-9@!$]+", collapsed)
    out = []
    changes = 0
    unit_re = re.compile(r"^(?:rs|inr)?\d+(?:k|m|cr|lakh|lakhs|hrs?|hours?|mins?|sec|am|pm|st|nd|rd|th)?$", re.IGNORECASE)
    for tok in tokens:
        lead_match = re.match(r"^([!@$]+)(.*)$", tok)
        lead_punc = ""
        core = tok
        if lead_match and lead_match.group(2):
            lead_punc, core = lead_match.group(1), lead_match.group(2)
        trail_punc = ""
        if core.endswith("!") and len(core) > 2:
            trail_punc = "!" + trail_punc
            core = core[:-1]

        if (
            re.fullmatch(r"[A-Za-z0-9@!$]+", core)
            and any(c.isalpha() for c in core)
            and any(c in "013457@!$" for c in core)
            and not unit_re.fullmatch(core)
        ):
            translated = core.translate(LEET_TOKEN_MAP)
            if translated != core:
                changes += 1
            out.append(lead_punc + translated + trail_punc)
            continue
        out.append(tok)
    return "".join(out), changes


def normalize_for_detection(text: str) -> dict[str, Any]:
    """Return normalized text plus adversarial obfuscation metadata (AF-11)."""
    if not text:
        return {
            "normalized": "",
            "deobfuscated": "",
            "zero_width_count": 0,
            "homoglyph_count": 0,
            "leetspeak_count": 0,
            "mixed_script_suspicious": False,
            "obfuscation_detected": False,
        }

    # Use NFC for Indic scripts and NFKC only if fullwidth compatibility chars exist,
    # keeping valid Malayalam/Bengali/Tamil/Hindi/Kannada/Telugu sequences intact.
    nfc = unicodedata.normalize("NFC", text)
    no_zw, zw_count = strip_zero_width(nfc)
    dehomoglyphed, hg_count = replace_homoglyphs(no_zw)
    deobfuscated, leet_count = deobfuscate_leetspeak(dehomoglyphed)
    normalized_ws = re.sub(r"\s+", " ", dehomoglyphed).strip()
    deobfuscated_ws = re.sub(r"\s+", " ", deobfuscated).strip()

    # Check suspicious intra-word mixed scripts (e.g., Latin + Cyrillic/Greek inside one token)
    mixed_intra_word = False
    for word in re.findall(r"\S+", no_zw):
        has_latin = any("a" <= c.lower() <= "z" for c in word)
        has_cyr_greek = any(("\u0400" <= c <= "\u04ff") or ("\u0370" <= c <= "\u03ff") for c in word)
        if has_latin and has_cyr_greek:
            mixed_intra_word = True
            break

    obfuscation_detected = (zw_count > 0) or (hg_count > 0) or (leet_count > 0) or mixed_intra_word
    return {
        "normalized": normalized_ws,
        "deobfuscated": deobfuscated_ws,
        "zero_width_count": zw_count,
        "homoglyph_count": hg_count,
        "leetspeak_count": leet_count,
        "mixed_script_suspicious": mixed_intra_word,
        "obfuscation_detected": obfuscation_detected,
    }


def canonical_text_key(text: str) -> str:
    """Create canonical hash key for deduplication and train/val/test leakage prevention."""
    cleaned = re.sub(r"\s+", " ", unicodedata.normalize("NFC", text or "").strip().lower())
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def detect_language(text: str) -> dict[str, Any]:
    """Detect primary language, script mixing, and whether script is supported across SRS Module 10."""
    if not text or not text.strip():
        return {"code": "en", "name": "English", "mixed": False, "scripts": ["Latin"], "supported": True}

    script_counts: dict[str, int] = {}
    latin_count = 0
    other_alpha_count = 0

    for ch in text:
        cp = ord(ch)
        if cp in SHARED_INDIC_PUNCT:
            continue
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            latin_count += 1
            continue
        matched = False
        for code, (lo, hi) in SCRIPT_RANGES.items():
            if lo <= cp <= hi:
                script_counts[code] = script_counts.get(code, 0) + 1
                matched = True
                break
        if not matched and ch.isalpha():
            other_alpha_count += 1

    scripts = []
    if latin_count > 0:
        scripts.append("Latin")
    script_names = {
        "ml": "Malayalam",
        "hi": "Devanagari",
        "ta": "Tamil",
        "kn": "Kannada",
        "te": "Telugu",
        "bn": "Bengali",
    }
    for code, cnt in sorted(script_counts.items(), key=lambda x: -x[1]):
        if cnt > 0:
            scripts.append(script_names[code])

    if script_counts:
        top_code = max(script_counts, key=script_counts.get)  # type: ignore[arg-type]
        if top_code == "hi" and any(w in text for w in MARATHI_MARKERS):
            top_code = "mr"
        names = {
            "ml": "Malayalam",
            "hi": "Hindi",
            "mr": "Marathi",
            "ta": "Tamil",
            "kn": "Kannada",
            "te": "Telugu",
            "bn": "Bengali",
        }
        return {
            "code": top_code,
            "name": names[top_code],
            "mixed": latin_count >= 3,
            "scripts": scripts,
            "supported": True,
        }

    # Unsupported non-Latin/non-Indic scripts (e.g. Arabic, Cyrillic, CJK)
    if other_alpha_count > latin_count and other_alpha_count >= 3:
        return {
            "code": "unsupported",
            "name": "Other Script",
            "mixed": latin_count >= 3,
            "scripts": scripts + ["Other"],
            "supported": False,
        }

    lower = text.lower()
    words = set(re.findall(r"[a-z]+", lower))
    best_rom = None
    best_hits = 0
    for code, markers in ROMANIZED_MARKERS.items():
        hits = sum(1 for m in markers if (" " in m and m in lower) or (m in words))
        if hits > best_hits:
            best_hits = hits
            best_rom = code

    if best_rom and best_hits >= 2:
        return {
            "code": best_rom,
            "name": ROMANIZED_NAMES[best_rom],
            "mixed": True,
            "scripts": ["Latin"],
            "supported": True,
        }

    return {"code": "en", "name": "English", "mixed": False, "scripts": ["Latin"], "supported": True}
