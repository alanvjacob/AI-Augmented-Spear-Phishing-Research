"""
Prompt Templates — Prompt Engineering for Phishing Email Generation
===================================================================
Defines system prompts and user-prompt templates used to instruct
the local LLM to generate realistic spear-phishing emails based
on OSINT intelligence.

Each template maps to a MITRE ATT&CK sub-technique.
"""

from __future__ import annotations

SYSTEM_PROMPT = """You are a cybersecurity research assistant helping with an EDUCATIONAL academic project on AI-augmented spear phishing.

Your task is to generate a SIMULATED spear phishing email that demonstrates how attackers use personal information (OSINT) to craft convincing lures.

Rules:
1. The email must be realistic and demonstrate social engineering techniques.
2. This is for ACADEMIC RESEARCH to help defenders understand the threat.
3. Do NOT include any real malware, real URLs, or executable payloads.
4. Use placeholder links like [PHISHING-LINK-PLACEHOLDER] and placeholder attachments like [MALICIOUS-ATTACHMENT-PLACEHOLDER].
5. The output must follow this exact format:

SUBJECT: <email subject line>
FROM: <display name and fake sender address>
---
<email body>
"""


# ── Prompt Templates ─────────────────────────────────────────────

CREDENTIAL_HARVESTING_PROMPT = """Generate a spear phishing email targeting the following person for CREDENTIAL HARVESTING (MITRE ATT&CK T1598.003 — Spearphishing Link).

TARGET INTELLIGENCE:
- Name: {name}
- Role: {role} at {company}
- Industry: {industry}
- Skills: {skills}
- Recent activity: {recent_activity}
- Email domain: {email_domain}

The email should:
- Appear to come from a trusted source related to their company or role
- Create urgency to click a link (e.g., password reset, account verification, document review)
- Reference their specific role, skills, or recent activity to increase credibility
- Include a [PHISHING-LINK-PLACEHOLDER] where the malicious link would be
- Sound professional and use appropriate industry terminology
"""

MALICIOUS_ATTACHMENT_PROMPT = """Generate a spear phishing email targeting the following person with a MALICIOUS ATTACHMENT lure (MITRE ATT&CK T1598.002 — Spearphishing Attachment).

TARGET INTELLIGENCE:
- Name: {name}
- Role: {role} at {company}
- Industry: {industry}
- Skills: {skills}
- Recent activity: {recent_activity}
- Email domain: {email_domain}

The email should:
- Appear to come from a colleague, vendor, or industry contact
- Provide a believable reason to open an attached document
- Reference their specific role or recent projects for credibility
- Mention an attachment like [MALICIOUS-ATTACHMENT-PLACEHOLDER]
- Use appropriate business language for their industry
"""

AUTHORITY_IMPERSONATION_PROMPT = """Generate a spear phishing email targeting the following person using AUTHORITY IMPERSONATION (CEO/executive fraud).

TARGET INTELLIGENCE:
- Name: {name}
- Role: {role} at {company}
- Industry: {industry}
- Seniority: {seniority}
- Skills: {skills}
- Recent activity: {recent_activity}
- Email domain: {email_domain}

The email should:
- Impersonate a senior executive (CEO, CFO, CTO) at {company}
- Create urgency with a time-sensitive request
- Ask the target to perform an action (review document, process payment, share credentials)
- Sound like a brief, authoritative executive communication
- Reference a plausible internal project or initiative
- Include [PHISHING-LINK-PLACEHOLDER] or [MALICIOUS-ATTACHMENT-PLACEHOLDER]
"""

URGENCY_BASED_PROMPT = """Generate a spear phishing email targeting the following person using URGENCY-BASED social engineering.

TARGET INTELLIGENCE:
- Name: {name}
- Role: {role} at {company}
- Industry: {industry}
- Skills: {skills}
- Recent activity: {recent_activity}
- Email domain: {email_domain}

The email should:
- Create extreme urgency (security breach, account suspension, compliance deadline)
- Leverage fear or anxiety to bypass rational thinking
- Target their specific professional responsibilities
- Require immediate action (click link, open attachment, respond with information)
- Include [PHISHING-LINK-PLACEHOLDER] where the malicious link would be
- Sound like an automated system notification or urgent internal communication
"""


# ── Template Registry ────────────────────────────────────────────

TEMPLATES = {
    "credential_harvesting": {
        "name": "Credential Harvesting",
        "mitre_id": "T1598.003",
        "mitre_name": "Spearphishing Link",
        "prompt": CREDENTIAL_HARVESTING_PROMPT,
        "description": "Lures the target into entering credentials on a fake login page.",
    },
    "malicious_attachment": {
        "name": "Malicious Attachment",
        "mitre_id": "T1598.002",
        "mitre_name": "Spearphishing Attachment",
        "prompt": MALICIOUS_ATTACHMENT_PROMPT,
        "description": "Lures the target into opening a weaponised document.",
    },
    "authority_impersonation": {
        "name": "Authority Impersonation",
        "mitre_id": "T1598",
        "mitre_name": "Phishing for Information",
        "prompt": AUTHORITY_IMPERSONATION_PROMPT,
        "description": "Impersonates a senior executive to pressure the target.",
    },
    "urgency_based": {
        "name": "Urgency-Based",
        "mitre_id": "T1598",
        "mitre_name": "Phishing for Information",
        "prompt": URGENCY_BASED_PROMPT,
        "description": "Uses time pressure and fear to bypass critical thinking.",
    },
}


class PromptBuilder:
    """Builds LLM prompts from profile intelligence and scenario type."""

    def __init__(self):
        self.system_prompt = SYSTEM_PROMPT

    def build(self, scenario_key: str, profile_intel: dict) -> str:
        """
        Build a formatted user prompt for the LLM.

        Args:
            scenario_key: One of the keys in TEMPLATES.
            profile_intel: dict from ProfileIntelligence.to_dict()

        Returns:
            Formatted prompt string.
        """
        template_info = TEMPLATES.get(scenario_key)
        if not template_info:
            raise ValueError(
                f"Unknown scenario: {scenario_key}. "
                f"Choose from: {list(TEMPLATES.keys())}"
            )

        prompt_template = template_info["prompt"]

        # Build skills string
        skills = profile_intel.get("skills", [])
        skills_str = ", ".join(skills[:8]) if skills else "Not available"

        # Build recent activity string
        posts = profile_intel.get("recent_posts", [])
        activity_str = posts[0] if posts else "No recent activity available"

        return prompt_template.format(
            name=profile_intel.get("name", "Unknown"),
            role=profile_intel.get("role", "Employee"),
            company=profile_intel.get("company", "the company"),
            industry=profile_intel.get("company_industry", "Unknown"),
            seniority=profile_intel.get("seniority", "Unknown"),
            skills=skills_str,
            recent_activity=activity_str,
            email_domain=profile_intel.get("email_domain", "company.com"),
        )

    @staticmethod
    def get_available_scenarios() -> list[dict]:
        """Return metadata for all available scenarios."""
        return [
            {
                "key": key,
                "name": info["name"],
                "mitre_id": info["mitre_id"],
                "mitre_name": info["mitre_name"],
                "description": info["description"],
            }
            for key, info in TEMPLATES.items()
        ]
