"""Dedicated pre-classifier self-harm & immediate-danger detector + Victim Support Chatbot (SRS 3.25, 16.3, Module 7)."""

from __future__ import annotations

import re
from typing import Any

from app.knowledge_base import EMERGENCY_HELPLINES

SELF_HARM_PATTERNS = [
    r"\b(?:kill myself|end my life|commit suicide|suicidal|want to die|wanna die|end it all)\b",
    r"\b(?:harm myself|hurt myself|cut myself|hang myself|jump off|overdose|no reason to live)\b",
    r"\b(?:can'?t take (?:it|this) anymore|better off dead|goodbye forever|finish my life)\b",
    r"\b(?:khudkushi|aatmahatya|mar jaunga|mar jaungi|jeena nahi|jaan de dunga)\b",
]

IMMEDIATE_DANGER_PATTERNS = [
    r"\b(?:someone is outside my (?:house|door|room)|breaking into my|threatening to kill me)\b",
    r"\b(?:going to attack me|he is coming to my house|holding me hostage|immediate danger)\b",
    r"\b(?:being followed right now|physical violence right now|armed outside)\b",
]

DISTRESS_PATTERNS = [
    r"\b(?:scared|terrified|panicking|panic attack|helpless|ashamed|crying|shaking|ruined)\b",
    r"\b(?:blackmail|sextortion|leak my photos|leak video|tell my family)\b",
]


def detect_immediate_crisis(text: str) -> dict[str, Any]:
    """Dedicated pre-classifier check for self-harm or immediate physical danger (SRS 3.25 & 16.3)."""
    cleaned = (text or "").strip()
    if not cleaned:
        return {"is_crisis": False, "crisis_type": None, "matched_phrases": []}

    self_harm_hits: list[str] = []
    for pat in SELF_HARM_PATTERNS:
        for m in re.finditer(pat, cleaned, re.IGNORECASE):
            self_harm_hits.append(m.group(0))

    danger_hits: list[str] = []
    for pat in IMMEDIATE_DANGER_PATTERNS:
        for m in re.finditer(pat, cleaned, re.IGNORECASE):
            danger_hits.append(m.group(0))

    if not self_harm_hits and not danger_hits:
        return {"is_crisis": False, "crisis_type": None, "matched_phrases": []}

    crisis_type = "self_harm_risk" if self_harm_hits else "immediate_physical_danger"
    mental_helplines = [h for h in EMERGENCY_HELPLINES if h["category"] in ("mental_health", "emergency", "safety")]

    return {
        "is_crisis": True,
        "crisis_type": crisis_type,
        "matched_phrases": list(dict.fromkeys(self_harm_hits + danger_hits)),
        "priority_message": (
            "Your safety matters most right now. Please pause and reach out immediately to a live human crisis responder "
            "or a trusted person near you. You do not have to face this alone."
        ),
        "emergency_actions": [
            "Call 112 immediately if you are in physical danger or at immediate risk of self-harm.",
            "Call Tele-MANAS (14416 or 1800-891-4416) or Kiran (1800-599-0019) for 24x7 confidential mental health support.",
            "Reach out right now to a trusted friend, parent, sibling, or doctor and stay with someone you trust.",
            "If someone is extorting or threatening you, stop replying to them — this situation can be handled safely.",
        ],
        "helplines": mental_helplines,
        "privacy_notice": (
            "CyberGuardian AI never automatically contacts anyone or discloses your information without your explicit consent "
            "or a legally authorized process. Support resources are not a substitute for professional medical/emergency care."
        ),
    }


def generate_support_chat_response(message: str, threat_type: str = "", history_count: int = 0) -> dict[str, Any]:
    """Generate trauma-informed, practical victim support response (SRS Module 4 & 7)."""
    crisis = detect_immediate_crisis(message)
    if crisis["is_crisis"]:
        return {
            "is_crisis": True,
            "crisis_details": crisis,
            "reply": crisis["priority_message"],
            "immediate_actions": crisis["emergency_actions"],
            "helplines": crisis["helplines"],
            "disclaimer": crisis["privacy_notice"],
        }

    msg_lower = message.lower()
    is_distressed = any(re.search(p, msg_lower, re.IGNORECASE) for p in DISTRESS_PATTERNS)

    if "sextortion" in threat_type.lower() or "blackmail" in threat_type.lower() or any(
        k in msg_lower for k in ("nude", "intimate", "video call", "blackmail", "leak", "sextortion")
    ):
        reply = (
            "Please take a deep breath — what happened is NOT your fault, and the person threatening you is committing a crime. "
            "Do NOT pay or send any further images, because paying almost always leads to repeat demands."
        )
        actions = [
            "Stop replying immediately, but do NOT delete chats or call logs yet.",
            "Take screenshots of the profile, phone numbers, URLs, threats, and payment IDs.",
            "Lock your Instagram/Facebook/WhatsApp privacy settings so strangers cannot see your contacts or tag you.",
            "Block and report the account once evidence is saved, and report to 1930 or cybercrime.gov.in (anonymous reporting is available).",
            "Consider talking to someone you trust or calling Tele-MANAS (14416) or Women Helpline (181) if you feel overwhelmed.",
        ]
    elif "digital arrest" in msg_lower or "police" in threat_type.lower() or any(
        k in msg_lower for k in ("cbi", "police", "customs", "arrest", "warrant", "narcotics")
    ):
        reply = (
            "There is NO such thing as 'digital arrest' under Indian law. Real police, CBI, Customs, or RBI officers NEVER "
            "hold you on a Skype/WhatsApp video call or ask for money to verify innocence."
        )
        actions = [
            "Hang up the call immediately — real officers do not forbid you from speaking to family.",
            "Do NOT transfer money to any 'RBI verification' or 'bail clearance' account.",
            "Save the caller numbers, screenshots, and fake notices, and report at 1930 / cybercrime.gov.in.",
        ]
    elif any(k in msg_lower for k in ("upi", "money", "lost", "debited", "paid", "bank", "fraud", "scammed")) or "upi" in threat_type.lower():
        reply = (
            "Act quickly — the first 1-2 hours are critical for financial fraud recovery. "
            "Start with your bank and the 1930 helpline immediately."
        )
        actions = [
            "Call 1930 right now or file immediately at https://cybercrime.gov.in/.",
            "Call your bank's official fraud helpline to freeze UPI/cards/netbanking (note: CyberGuardian cannot freeze funds itself).",
            "Save the 12-digit UTR / transaction reference ID, timestamp, and recipient UPI ID.",
            "Use our 'I Have Been Scammed' checklist and Complaint Draft Assistant to organize everything.",
        ]
    else:
        reply = (
            "I'm here with you confidentially. You can share what happened — whether it's a suspicious message, blackmail threat, "
            "fake official call, or lost money — and we will go step by step."
            if history_count <= 2
            else "Let's focus on one safe next step at a time: preserve evidence, avoid paying or sharing OTPs, and verify independently."
        )
        actions = [
            "Do not send money, OTPs, UPI PINs, or install screen-sharing apps.",
            "Save screenshots of suspicious messages, URLs, and phone numbers.",
            "Scan suspicious text/links/QRs in CyberGuardian or generate an incident draft when ready.",
        ]

    if is_distressed:
        reply += " Feeling anxious or scared right now is completely understandable — you are safe here and help is available."

    return {
        "is_crisis": False,
        "crisis_details": None,
        "reply": reply,
        "immediate_actions": actions,
        "helplines": EMERGENCY_HELPLINES,
        "disclaimer": "CyberGuardian support provides emergency guidance and verified helplines; it is not a substitute for professional mental health or legal care.",
    }
