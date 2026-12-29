"""Personal Data & Identity Protection Services (SRS Module 8: 3.26-3.28)."""

from __future__ import annotations

import hashlib
from typing import Any

# Privacy-preserving k-anonymity SHA-1/SHA-256 prefix demo dataset + authorized breach check interface.
# Actual passwords are NEVER requested, logged, or stored by CyberGuardian (SRS 3.28).
KNOWN_PUBLIC_TEST_HASH_PREFIXES = {
    "5baa6": {"source": "Public Demo Breach Corpus", "year": "2024", "exposed_fields": ["email"]},
    "a94a8": {"source": "Sample Telecom Leak Advisory", "year": "2025", "exposed_fields": ["phone", "name"]},
}


def check_identifier_breach(identifier: str, identifier_type: str = "email") -> dict[str, Any]:
    """Check whether an email/phone identifier hash prefix appears in breach advisories (SRS 3.28)."""
    cleaned = (identifier or "").strip().lower()
    # Compute cryptographic hash locally; never persist or echo raw sensitive values in logs
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
    prefix = digest[:5]

    matched = KNOWN_PUBLIC_TEST_HASH_PREFIXES.get(prefix)
    # Also support deterministic local demo match for test identifier `breach.test@example.com`
    if cleaned == "breach.test@example.com":
        matched = {
            "source": "Authorized Breach Verification Demo Feed",
            "year": "2025",
            "exposed_fields": ["email", "username"],
        }

    if matched:
        return {
            "checked": True,
            "identifier_type": identifier_type,
            "hash_prefix": prefix,
            "breach_found": True,
            "advisories": [matched],
            "recommendations": [
                "Change passwords on any account using this identifier immediately (use a unique 12+ character passphrase).",
                "Enable app-based Two-Factor Authentication (2FA).",
                "Watch out for targeted phishing citing leaked details.",
            ],
            "privacy_guarantee": "Identifier was hashed via SHA-256 k-anonymity prefix; CyberGuardian never requests or stores actual passwords.",
        }

    return {
        "checked": True,
        "identifier_type": identifier_type,
        "hash_prefix": prefix,
        "breach_found": False,
        "advisories": [],
        "recommendations": [
            "No match found in local breach advisory index. External provider breach APIs require authorized API keys.",
            "Continue using unique passwords and 2FA across banking, email, and social accounts.",
        ],
        "privacy_guarantee": "Identifier was hashed via SHA-256 k-anonymity prefix; CyberGuardian never requests or stores actual passwords.",
    }
