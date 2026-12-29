"""WhatsApp Chat Export Parser & Multi-Message Threat Analyzer (Module 1 & 4)."""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from app.services.crisis_detector import detect_immediate_crisis
from app.services.scam_detector import analyze_text

# Matches common Android/iOS WhatsApp export lines:
# "29/12/2026, 15:30 - +91 98765 43210: message" or "[29/12/26, 3:30:10 PM] Sender: message"
WA_LINE_RE = re.compile(
    r"^(?:\[)?(\d{1,2}[/-]\d{1,2}[/-]\d{2,4},?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*[APap][Mm])?)(?:\]\s*|\s+-\s+)([^:]+):\s*(.*)$"
)

FAMILY_IMPERSONATION_PATTERNS = [
    r"\b(?:mom|dad|mama|papa|mummy|daddy|beta|beti|son|daughter)\b",
    r"\b(?:new number|lost (?:my )?phone|broken phone|changed number)\b",
    r"\b(?:accident|hospital|police station|emergency|stuck|urgent(?:ly)?)\b",
    r"\b(?:send money|transfer|upi|cash|pay right now)\b",
]


def parse_whatsapp_export(raw_text: str) -> list[dict[str, str]]:
    """Parse raw WhatsApp exported `.txt` chat text into structured messages."""
    messages: list[dict[str, str]] = []
    for line in (raw_text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        m = WA_LINE_RE.match(line)
        if m:
            messages.append({
                "timestamp": m.group(1).strip(),
                "sender": m.group(2).strip(),
                "content": m.group(3).strip(),
            })
        elif messages:
            messages[-1]["content"] += " " + line
        else:
            messages.append({"timestamp": "", "sender": "Unknown", "content": line})
    return messages


def analyze_whatsapp_conversation(
    raw_text: str | None = None,
    messages: list[dict[str, Any]] | None = None,
    db: Session | None = None,
) -> dict[str, Any]:
    """Analyze a WhatsApp conversation for scams, sextortion, family impersonation, and crisis signals."""
    parsed = messages if messages is not None else parse_whatsapp_export(raw_text or "")
    if not parsed:
        return {
            "crisis_triggered": False,
            "risk_level": "Low",
            "risk_score": 0,
            "is_scam": False,
            "message_count": 0,
            "participants": [],
            "flagged_messages": [],
            "categories": [],
            "indicators": [],
            "family_impersonation_detected": False,
            "sextortion_detected": False,
            "explanation": "No messages found to analyze.",
            "recommended_actions": [],
        }

    full_joined = "\n".join(str(m.get("content", "")) for m in parsed)
    crisis = detect_immediate_crisis(full_joined)
    if crisis["is_crisis"]:
        return {
            "crisis_triggered": True,
            "crisis_details": crisis,
            "risk_level": "Critical",
            "risk_score": 100,
            "is_scam": False,
            "message_count": len(parsed),
            "participants": list(dict.fromkeys(str(m.get("sender", "Unknown")) for m in parsed)),
            "flagged_messages": [],
            "categories": ["emergency_human_support"],
            "indicators": ["immediate_crisis_or_self_harm"],
            "explanation": crisis["priority_message"],
            "recommended_actions": crisis["emergency_actions"],
        }

    participants = list(dict.fromkeys(str(m.get("sender", "Unknown")) for m in parsed))
    flagged_messages: list[dict[str, Any]] = []
    agg_categories: list[str] = []
    agg_indicators: list[str] = []
    max_score = 0
    family_hits = 0

    for idx, msg in enumerate(parsed):
        content = str(msg.get("content", "")).strip()
        if not content:
            continue
        res = analyze_text(content, db=db, source_type="whatsapp")
        fam_matches = sum(1 for pat in FAMILY_IMPERSONATION_PATTERNS if re.search(pat, content, re.IGNORECASE))
        if fam_matches >= 3:
            family_hits += 1
            if "authority_impersonation" not in res["categories"]:
                res["categories"].append("general_scam")

        if res["is_scam"] or res["risk_level"] in ("Medium", "High", "Critical") or fam_matches >= 3:
            max_score = max(max_score, res["risk_score"], 72 if fam_matches >= 3 else 0)
            flagged_messages.append({
                "index": idx,
                "sender": msg.get("sender", "Unknown"),
                "timestamp": msg.get("timestamp", ""),
                "excerpt": content[:180],
                "risk_level": res["risk_level"],
                "risk_score": res["risk_score"],
                "categories": res["categories"],
                "highlighted_phrases": res["highlighted_phrases"],
                "explanation": res["explanation"],
            })
            for c in res["categories"]:
                if c not in agg_categories:
                    agg_categories.append(c)
            for ind in res["indicators"]:
                if ind not in agg_indicators:
                    agg_indicators.append(ind)

    # Also run holistic analysis over combined conversation (catches multi-turn escalation)
    holistic = analyze_text(full_joined[:20000], db=db, source_type="whatsapp")
    max_score = max(max_score, holistic["risk_score"])
    for c in holistic["categories"]:
        if c not in agg_categories:
            agg_categories.append(c)
    for ind in holistic["indicators"]:
        if ind not in agg_indicators:
            agg_indicators.append(ind)

    family_impersonation = family_hits > 0 or (
        sum(1 for pat in FAMILY_IMPERSONATION_PATTERNS if re.search(pat, full_joined, re.IGNORECASE)) >= 3
    )
    if family_impersonation and "family_impersonation" not in agg_indicators:
        agg_indicators.append("family_impersonation")
        max_score = max(max_score, 74)

    sextortion_detected = "sextortion" in agg_categories or "blackmail" in agg_categories
    if max_score >= 80:
        risk_level = "Critical"
    elif max_score >= 55:
        risk_level = "High"
    elif max_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "crisis_triggered": False,
        "risk_level": risk_level,
        "risk_score": max_score,
        "is_scam": risk_level in ("High", "Critical"),
        "message_count": len(parsed),
        "participants_count": len(participants),
        "participants": participants,
        "flagged_messages": flagged_messages,
        "categories": agg_categories,
        "indicators": agg_indicators,
        "family_impersonation_detected": family_impersonation,
        "sextortion_detected": sextortion_detected,
        "screen_share_or_apk_warning": holistic["screen_share_or_apk_warning"],
        "explanation": holistic["explanation"],
        "recommended_actions": holistic["recommended_actions"],
        "monitoring_scope_notice": "Private chats are analyzed only from content you explicitly pasted or uploaded.",
    }
