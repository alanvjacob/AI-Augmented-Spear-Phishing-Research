"""
Attack Scenarios — Pre-defined phishing attack configurations
=============================================================
Maps attack scenarios to MITRE ATT&CK techniques with metadata
about urgency, target roles, and social engineering tactics.
"""

ATTACK_SCENARIOS = {
    "credential_harvesting": {
        "name": "Credential Harvesting",
        "description": (
            "Phishing email containing a link to a fake login portal "
            "designed to capture the target's credentials."
        ),
        "mitre_technique": "T1598.003",
        "mitre_name": "Phishing for Information: Spearphishing Link",
        "tactic": "Reconnaissance",
        "urgency": "medium",
        "target_roles": ["All roles"],
        "social_engineering_tactics": [
            "Password expiry notification",
            "Account verification request",
            "Shared document notification",
            "Multi-factor authentication setup",
        ],
        "indicators": [
            "Contains link to external or look-alike domain",
            "Urgency language around account access",
            "Impersonates IT/security department",
        ],
    },
    "malicious_attachment": {
        "name": "Malicious Attachment",
        "description": (
            "Phishing email with an attached document (PDF, DOCX, XLSX) "
            "that may contain macros, exploits, or other payloads."
        ),
        "mitre_technique": "T1598.002",
        "mitre_name": "Phishing for Information: Spearphishing Attachment",
        "tactic": "Reconnaissance",
        "urgency": "medium",
        "target_roles": ["Finance", "HR", "Management", "Legal"],
        "social_engineering_tactics": [
            "Invoice requiring approval",
            "Compliance document review",
            "Contract or proposal review",
            "Performance review documents",
        ],
        "indicators": [
            "Contains file attachment",
            "Attachment has macro-enabled format (.docm, .xlsm)",
            "Urgency to open/review document",
        ],
    },
    "authority_impersonation": {
        "name": "CEO / Executive Fraud",
        "description": (
            "Email impersonating a senior executive (CEO, CFO, CTO) "
            "to pressure the target into performing an action."
        ),
        "mitre_technique": "T1598",
        "mitre_name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "urgency": "high",
        "target_roles": ["Finance", "HR", "Executive Assistant", "IT Admin"],
        "social_engineering_tactics": [
            "Urgent wire transfer request",
            "Confidential acquisition documents",
            "Employee data request",
            "Vendor payment change",
        ],
        "indicators": [
            "Sender claims to be a C-level executive",
            "Requests confidentiality",
            "Unusual or out-of-process request",
            "Pressure to act quickly",
        ],
    },
    "urgency_based": {
        "name": "Urgency / Fear-Based",
        "description": (
            "Email creating extreme urgency through fear of security "
            "breach, account lockout, or compliance violation."
        ),
        "mitre_technique": "T1598",
        "mitre_name": "Phishing for Information",
        "tactic": "Reconnaissance",
        "urgency": "critical",
        "target_roles": ["All roles"],
        "social_engineering_tactics": [
            "Security breach notification",
            "Account suspension warning",
            "Compliance deadline violation",
            "Unauthorized access alert",
        ],
        "indicators": [
            "Extreme urgency language",
            "Threat of account suspension or legal action",
            "Time-limited deadline (hours, not days)",
            "Impersonates security/IT operations",
        ],
    },
}


def get_scenario(key: str) -> dict:
    """Get a specific scenario by key."""
    scenario = ATTACK_SCENARIOS.get(key)
    if not scenario:
        raise ValueError(
            f"Unknown scenario '{key}'. "
            f"Available: {list(ATTACK_SCENARIOS.keys())}"
        )
    return scenario


def get_all_scenarios() -> list[dict]:
    """Return all scenarios with their keys."""
    return [
        {"key": k, **v}
        for k, v in ATTACK_SCENARIOS.items()
    ]
