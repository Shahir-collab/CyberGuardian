"""Cybercrime Reporting, FIR Draft Assistant, and 'I Have Been Scammed' Checklist Service (Modules 5, 6, 13)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.knowledge_base import EMERGENCY_HELPLINES, INDIAN_BANKS_AND_PSP, OFFICIAL_PORTALS


def build_fir_and_portal_draft(
    draft_id: str,
    category: str,
    incident_datetime: str,
    description: str,
    financial_loss: float,
    suspect_info: str,
    transaction_id: str,
    evidence_list: list[str],
    complainant_name: str,
    contact_number: str,
    email_address: str,
    address: str,
) -> dict[str, Any]:
    """Generate structured cybercrime complaint & FIR preparation draft (SRS 3.19-3.22)."""
    now_str = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    ev_lines = "\n".join(f"  - {item}" for item in evidence_list) if evidence_list else "  - Screenshots / transaction records attached separately"

    draft_text = f"""====================================================================
CYBERCRIME COMPLAINT & FIR PREPARATION DRAFT (NOT AN OFFICIAL FIR)
Draft Reference: {draft_id}
Generated: {now_str}
====================================================================

IMPORTANT NOTICE:
This document is a user-prepared draft to help you file a complaint on the
National Cyber Crime Reporting Portal (https://cybercrime.gov.in/) or at your
local police / cyber cell station. Submitting or generating this draft in
CyberGuardian AI does NOT automatically register an official FIR.

1. COMPLAINANT DETAILS (For User Review):
   Name          : {complainant_name}
   Phone         : {contact_number}
   Email         : {email_address}
   Address       : {address}

2. INCIDENT SUMMARY:
   Category      : {category.replace('_', ' ').upper()}
   Date & Time   : {incident_datetime}
   Financial Loss: INR {financial_loss:,.2f}
   Transaction ID: {transaction_id or 'N/A'}

3. DETAILED DESCRIPTION:
   {description}

4. SUSPECT DETAILS (Phone / UPI ID / URL / Handle / Bank A/C):
   {suspect_info or 'Not available'}

5. PRESERVED EVIDENCE CHECKLIST:
{ev_lines}

6. REQUIRED DOCUMENTS FOR POLICE STATION / CYBER CELL:
   - Copy of complaint acknowledgement from https://cybercrime.gov.in/
   - Bank statement / UPI transaction receipt showing UTR & timestamp
   - Uncropped screenshots of chat/SMS/URL/QR/caller logs
   - Government photo ID (masked copy recommended unless original required for verification)

7. OFFICIAL REPORTING CHANNELS:
   - National Cyber Financial Fraud Helpline: 1930 (24x7)
   - National Cyber Crime Reporting Portal  : https://cybercrime.gov.in/
   - Emergency Police Assistance           : 112
====================================================================
"""
    return {
        "draft_text": draft_text,
        "portal_url": "https://cybercrime.gov.in/",
        "is_official_fir": False,
        "distinction_notice": (
            "Portal Complaint vs FIR (SRS 3.21): Filing online at cybercrime.gov.in creates an official cybercrime portal complaint "
            "acknowledgement. A formal First Information Report (FIR) is registered only by authorized police officers after reviewing "
            "your complaint and evidence. This draft never registers an FIR on its own."
        ),
        "required_documents": [
            "12-digit UTR / UPI / bank transaction reference & bank statement",
            "Screenshots of suspicious messages, caller numbers, URLs, or QR codes",
            "Cybercrime.gov.in complaint acknowledgement number (once submitted)",
            "Valid ID proof when visiting the local Cyber Crime Police Station",
        ],
        "helplines": EMERGENCY_HELPLINES,
        "official_portals": OFFICIAL_PORTALS,
    }


def build_scam_response_checklist(bank_code: str = "general", fraud_type: str = "upi_fraud") -> dict[str, Any]:
    """Create timestamped 'I Have Been Scammed' single-screen action checklist (AF-04 & Module 5)."""
    bank = next((b for b in INDIAN_BANKS_AND_PSP if b["code"] == bank_code.lower()), None)
    now_iso = datetime.now(timezone.utc).isoformat()
    bank_label = bank["name"] if bank else "your bank / payment app"
    bank_phones = ", ".join(bank["toll_free"]) if bank else "official helpline on the back of your debit card"

    steps = [
        {
            "id": "step_1930",
            "title": "1. Call 1930 Immediately (Golden Hour Freeze Request)",
            "description": "Dial 1930 right now with the transaction amount, date/time, and 12-digit UTR number to request a lien on destination accounts.",
            "completed": False,
            "completed_at": None,
            "action_url": "tel:1930",
        },
        {
            "id": "step_bank",
            "title": f"2. Contact {bank_label} Immediately",
            "description": f"Call {bank_phones} to block compromised UPI, cards, or netbanking. CyberGuardian cannot reverse or freeze transactions without bank authorization.",
            "completed": False,
            "completed_at": None,
            "action_url": bank["official_url"] if bank else None,
        },
        {
            "id": "step_portal",
            "title": "3. Submit Official Report on cybercrime.gov.in",
            "description": "File the incident on the National Cyber Crime Reporting Portal and save your acknowledgement number.",
            "completed": False,
            "completed_at": None,
            "action_url": "https://cybercrime.gov.in/",
        },
        {
            "id": "step_evidence",
            "title": "4. Preserve All Evidence (Do NOT Delete Chats)",
            "description": "Screenshot transaction alerts, UTR IDs, chat threads, caller numbers, phishing URLs, and QR images.",
            "completed": False,
            "completed_at": None,
            "action_url": None,
        },
        {
            "id": "step_secure",
            "title": "5. Secure Device & Accounts",
            "description": "Uninstall any screen-sharing app (AnyDesk/TeamViewer) or unknown APK, change banking/UPI PINs and email passwords, and check linked devices.",
            "completed": False,
            "completed_at": None,
            "action_url": None,
        },
        {
            "id": "step_draft",
            "title": "6. Prepare Complaint / FIR Summary",
            "description": "Generate your structured complaint summary in CyberGuardian for cyber cell submission or bank dispute follow-up.",
            "completed": False,
            "completed_at": None,
            "action_url": None,
        },
    ]

    return {
        "bank": bank,
        "fraud_type": fraud_type,
        "steps": steps,
        "created_at": now_iso,
        "bank_disclaimer": "Important: CyberGuardian AI cannot reverse or freeze bank/UPI transactions directly; only your bank and authorized law enforcement channels can take account action.",
    }
