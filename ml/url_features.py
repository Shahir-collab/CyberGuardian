"""Strict prediction-time URL-only feature extraction (zero HTML/page-fetch leakage)."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, urlparse

import tldextract

# Offline PSL extractor with cache_dir=None so it never attempts network refresh or site-packages writes
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "s.id", "rebrand.ly",
    "short.link", "cli.gs", "qr.ae", "lnkd.in", "adf.ly", "v.gd",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan", "work",
    "buzz", "icu", "vip", "cfd", "rest", "cam", "monster", "support", "surf",
    "zip", "mov", "pw", "cc", "ws",
}

TRUSTED_BRANDS: dict[str, list[str]] = {
    "sbi": ["onlinesbi.sbi", "sbi.co.in", "sbi.bank.in", "yonobusiness.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "kotak": ["kotak.com", "kotakbank.com"],
    "pnb": ["pnbindia.in"],
    "paytm": ["paytm.com", "paytmbank.com"],
    "phonepe": ["phonepe.com"],
    "google": ["google.com", "pay.google.com", "accounts.google.com"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "login.microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "uidai": ["uidai.gov.in", "myaadhaar.uidai.gov.in"],
    "incometax": ["incometax.gov.in"],
    "cybercrime": ["cybercrime.gov.in"],
    "rbi": ["rbi.org.in"],
    "npci": ["npci.org.in"],
    "indiapost": ["indiapost.gov.in"],
    "whatsapp": ["whatsapp.com", "web.whatsapp.com"],
    "epfo": ["epfindia.gov.in"],
}

SUSPICIOUS_URL_KEYWORDS = [
    "login", "signin", "verify", "kyc", "update", "secure", "account",
    "banking", "confirm", "wallet", "upi", "refund", "reward", "prize",
    "unlock", "suspend", "blocked", "support", "helpdesk", "challan",
    "parcel", "customs", "bonus", "claim", "password", "otp", "pan", "aadhaar",
]

URL_FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "registered_domain_length",
    "tld_length",
    "subdomain_length",
    "is_ip",
    "num_subdomains",
    "path_depth",
    "path_length",
    "query_length",
    "num_query_params",
    "has_https",
    "has_http_only",
    "digit_count",
    "digit_ratio",
    "letter_count",
    "letter_ratio",
    "special_char_count",
    "special_char_ratio",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_equals",
    "num_qmark",
    "num_amp",
    "num_at",
    "num_percent",
    "has_obfuscation",
    "has_punycode",
    "char_continuation_rate",
    "is_shortener",
    "suspicious_tld",
    "has_brand_keyword",
    "brand_impersonation_mismatch",
    "min_brand_edit_distance",
    "suspicious_keyword_count",
    "has_redirect_param",
    "domain_entropy",
    "port_nonstandard",
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _char_continuation_rate(s: str) -> float:
    """Compute longest consecutive char-class runs ratio (lexical-only, no HTML)."""
    if not s:
        return 0.0
    max_alpha = max((len(m.group(0)) for m in re.finditer(r"[A-Za-z]+", s)), default=0)
    max_digit = max((len(m.group(0)) for m in re.finditer(r"[0-9]+", s)), default=0)
    max_spec = max((len(m.group(0)) for m in re.finditer(r"[^A-Za-z0-9]+", s)), default=0)
    return (max_alpha + max_digit + max_spec) / max(len(s), 1)


def normalize_url_input(url: str) -> str:
    url = (url or "").strip()
    if url and "://" not in url and not url.lower().startswith("upi:"):
        return "http://" + url
    return url


def extract_url_components(url: str) -> dict[str, Any]:
    """Extract structural metadata and strict prediction-time features for a URL."""
    raw = (url or "").strip()
    normalized = normalize_url_input(raw)
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    ext = _EXTRACTOR(normalized)

    registered_domain = ".".join(p for p in [ext.domain, ext.suffix] if p).lower()
    subdomain = (ext.subdomain or "").lower()
    suffix = (ext.suffix or "").lower()
    domain_core = (ext.domain or "").lower()

    is_ip = 0
    try:
        if host:
            ipaddress.ip_address(host)
            is_ip = 1
    except ValueError:
        is_ip = 0

    sub_parts = [p for p in subdomain.split(".") if p and p != "www"]
    path = parsed.path or ""
    path_segments = [s for s in path.split("/") if s]
    query = parsed.query or ""
    qs = parse_qs(query, keep_blank_values=True)

    scheme = (parsed.scheme or "").lower()
    has_https = 1 if scheme == "https" else 0
    has_http_only = 1 if scheme == "http" else 0

    url_len = len(raw)
    digit_count = sum(c.isdigit() for c in raw)
    letter_count = sum(c.isalpha() for c in raw)
    special_count = sum((not c.isalnum()) for c in raw)

    num_dots = raw.count(".")
    num_hyphens = raw.count("-")
    num_underscores = raw.count("_")
    num_slashes = raw.count("/")
    num_equals = raw.count("=")
    num_qmark = raw.count("?")
    num_amp = raw.count("&")
    num_at = raw.count("@")
    num_percent = raw.count("%")

    has_obfuscation = 1 if (num_at > 0 or num_percent > 0 or "xn--" in host or bool(re.search(r"0x[0-9a-f]+", host))) else 0
    has_punycode = 1 if "xn--" in host else 0
    is_shortener = 1 if registered_domain in URL_SHORTENERS or host in URL_SHORTENERS else 0
    tld_top = suffix.split(".")[-1] if suffix else ""
    suspicious_tld = 1 if (suffix in SUSPICIOUS_TLDS or tld_top in SUSPICIOUS_TLDS) else 0

    # Brand impersonation & typosquatting check
    url_lower = raw.lower()
    has_brand_keyword = 0
    brand_mismatch = 0
    matched_brands: list[str] = []
    min_brand_dist = 15
    typosquat_brand: str | None = None

    for brand, official_domains in TRUSTED_BRANDS.items():
        if brand in domain_core or brand in subdomain or brand in path.lower():
            has_brand_keyword = 1
            matched_brands.append(brand)
            is_official = any(
                registered_domain == od or host == od or host.endswith("." + od)
                for od in official_domains
            )
            if not is_official and (brand in host):
                brand_mismatch = 1

        if domain_core and len(domain_core) >= 3:
            if abs(len(domain_core) - len(brand)) <= 3:
                dist = _levenshtein(domain_core, brand)
                if dist < min_brand_dist:
                    min_brand_dist = dist
            else:
                min_brand_dist = min(min_brand_dist, abs(len(domain_core) - len(brand)))

            if typosquat_brand is None and len(brand) >= 4 and abs(len(domain_core) - len(brand)) <= 2:
                dist_b = _levenshtein(domain_core, brand)
                if 1 <= dist_b <= 2:
                    is_official = any(registered_domain == od or host == od or host.endswith("." + od) for od in official_domains)
                    if not is_official:
                        typosquat_brand = brand
                        brand_mismatch = 1

            if typosquat_brand is None:
                for od in official_domains:
                    od_label = od.split(".")[0]
                    if len(od_label) >= 4 and abs(len(domain_core) - len(od_label)) <= 2:
                        d2 = _levenshtein(domain_core, od_label)
                        if d2 < min_brand_dist:
                            min_brand_dist = d2
                        if 1 <= d2 <= 2:
                            is_official = any(registered_domain == od2 or host == od2 or host.endswith("." + od2) for od2 in official_domains)
                            if not is_official:
                                typosquat_brand = brand
                                brand_mismatch = 1
                                break

    susp_kw_hits = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in url_lower]
    redirect_keys = {"url", "redirect", "next", "redir", "target", "dest", "continue", "return", "goto"}
    has_redirect_param = 1 if any(k.lower() in redirect_keys for k in qs.keys()) else 0

    port_nonstandard = 0
    try:
        if parsed.port and parsed.port not in (80, 443):
            port_nonstandard = 1
    except ValueError:
        port_nonstandard = 1

    features = [
        float(url_len),
        float(len(host)),
        float(len(registered_domain)),
        float(len(suffix)),
        float(len(subdomain)),
        float(is_ip),
        float(len(sub_parts)),
        float(len(path_segments)),
        float(len(path)),
        float(len(query)),
        float(len(qs)),
        float(has_https),
        float(has_http_only),
        float(digit_count),
        float(digit_count / max(url_len, 1)),
        float(letter_count),
        float(letter_count / max(url_len, 1)),
        float(special_count),
        float(special_count / max(url_len, 1)),
        float(num_dots),
        float(num_hyphens),
        float(num_underscores),
        float(num_slashes),
        float(num_equals),
        float(num_qmark),
        float(num_amp),
        float(num_at),
        float(num_percent),
        float(has_obfuscation),
        float(has_punycode),
        float(_char_continuation_rate(host or raw)),
        float(is_shortener),
        float(suspicious_tld),
        float(has_brand_keyword),
        float(brand_mismatch),
        float(min_brand_dist),
        float(len(susp_kw_hits)),
        float(has_redirect_param),
        float(_shannon_entropy(domain_core + subdomain)),
        float(port_nonstandard),
    ]

    return {
        "normalized_url": normalized,
        "scheme": scheme,
        "host": host,
        "subdomain": subdomain,
        "domain_core": domain_core,
        "suffix": suffix,
        "registered_domain": registered_domain,
        "path": path,
        "query_params": list(qs.keys()),
        "is_ip": bool(is_ip),
        "has_https": bool(has_https),
        "is_shortener": bool(is_shortener),
        "suspicious_tld": bool(suspicious_tld),
        "has_obfuscation": bool(has_obfuscation),
        "has_punycode": bool(has_punycode),
        "brand_impersonation_mismatch": bool(brand_mismatch),
        "matched_brands": matched_brands,
        "typosquat_brand": typosquat_brand,
        "suspicious_keywords": susp_kw_hits,
        "has_redirect_param": bool(has_redirect_param),
        "feature_vector": features,
        "feature_dict": dict(zip(URL_FEATURE_NAMES, features)),
    }
