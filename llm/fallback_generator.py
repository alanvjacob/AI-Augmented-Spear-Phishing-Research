"""
Fallback Generator — Template-based email generation without LLM
================================================================
Provides pre-written email templates that can be personalised
with OSINT data when Ollama / LLM is not available.
"""

import random
import logging

logger = logging.getLogger(__name__)


# ── Pre-written templates ────────────────────────────────────────

_CREDENTIAL_TEMPLATES = [
    {
        "subject": "Action Required: Verify Your {company} Account",
        "from": "{company} IT Security <security@{email_domain}>",
        "body": (
            "Dear {name},\n\n"
            "We've detected unusual sign-in activity on your {company} account. "
            "As part of our ongoing security measures, we need you to verify your "
            "identity within the next 24 hours.\n\n"
            "Please click the link below to confirm your credentials:\n"
            "[PHISHING-LINK-PLACEHOLDER]\n\n"
            "If you do not verify your account by end of business today, your "
            "access to {company} systems will be temporarily suspended.\n\n"
            "This is especially important for team members in {role} roles, "
            "as your access level requires enhanced verification.\n\n"
            "Best regards,\n"
            "{company} Information Security Team"
        ),
    },
    {
        "subject": "Shared Document: Q4 {industry} Report for {name}",
        "from": "SharePoint Notifications <noreply@{email_domain}>",
        "body": (
            "Hi {name},\n\n"
            "A new document has been shared with you that requires your review.\n\n"
            "Document: 'Q4 {industry} Strategic Analysis — Confidential'\n"
            "Shared by: Leadership Team\n\n"
            "Given your expertise in {skills_short}, your input on this report "
            "would be highly valuable.\n\n"
            "View Document: [PHISHING-LINK-PLACEHOLDER]\n\n"
            "Please review and provide your feedback by Friday.\n\n"
            "— {company} Document Management System"
        ),
    },
]

_ATTACHMENT_TEMPLATES = [
    {
        "subject": "Updated {industry} Compliance Requirements — Action Needed",
        "from": "{company} Compliance <compliance@{email_domain}>",
        "body": (
            "Dear {name},\n\n"
            "Please find attached the updated compliance requirements that affect "
            "the {role} function at {company}.\n\n"
            "Given recent regulatory changes in the {industry} sector, all team "
            "members are required to review the attached document and acknowledge "
            "receipt by end of week.\n\n"
            "📎 Attachment: [MALICIOUS-ATTACHMENT-PLACEHOLDER]\n\n"
            "If you have any questions about how these changes impact your work "
            "with {skills_short}, please contact the compliance team.\n\n"
            "Best regards,\n"
            "{company} Compliance Department"
        ),
    },
    {
        "subject": "Invoice #{invoice_num} — Requires Your Approval",
        "from": "Accounts Payable <ap@{email_domain}>",
        "body": (
            "Hi {name},\n\n"
            "Please review and approve the attached invoice for processing.\n\n"
            "Invoice #: {invoice_num}\n"
            "Amount: $47,250.00\n"
            "Vendor: TechSolutions International\n"
            "Due Date: This Friday\n\n"
            "📎 Attachment: [MALICIOUS-ATTACHMENT-PLACEHOLDER]\n\n"
            "As {role} at {company}, your approval is required for invoices "
            "above $25,000. Please review at your earliest convenience.\n\n"
            "Thank you,\n"
            "Accounts Payable — {company}"
        ),
    },
]

_AUTHORITY_TEMPLATES = [
    {
        "subject": "Quick Favour — Confidential",
        "from": "James Mitchell, CEO <j.mitchell@{email_domain}>",
        "body": (
            "Hi {name},\n\n"
            "Are you at your desk? I need a quick favour and can't call right now — "
            "I'm in back-to-back board meetings.\n\n"
            "I need you to review an acquisition document urgently. It's highly "
            "confidential so please don't discuss it with anyone else on the team yet.\n\n"
            "Download it here: [PHISHING-LINK-PLACEHOLDER]\n\n"
            "Can you get back to me within the hour? This is time-sensitive.\n\n"
            "Thanks,\n"
            "James"
        ),
    },
]

_URGENCY_TEMPLATES = [
    {
        "subject": "🚨 URGENT: Security Breach Detected — Immediate Action Required",
        "from": "{company} Security Operations <soc@{email_domain}>",
        "body": (
            "SECURITY ALERT\n"
            "━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
            "Dear {name},\n\n"
            "Our Security Operations Center has detected a potential breach "
            "affecting your account. Unauthorized access was attempted from an "
            "unrecognized device at 03:47 AM today.\n\n"
            "AFFECTED SYSTEMS: {company} {skills_short} infrastructure\n"
            "THREAT LEVEL: HIGH\n"
            "STATUS: Requires immediate verification\n\n"
            "To secure your account, you must verify your identity immediately:\n"
            "[PHISHING-LINK-PLACEHOLDER]\n\n"
            "⚠️ Failure to verify within 2 hours will result in automatic "
            "account lockout per {company} security policy.\n\n"
            "— {company} Security Operations Center\n"
            "This is an automated security notification."
        ),
    },
]

_ALL_TEMPLATES = {
    "credential_harvesting": _CREDENTIAL_TEMPLATES,
    "malicious_attachment": _ATTACHMENT_TEMPLATES,
    "authority_impersonation": _AUTHORITY_TEMPLATES,
    "urgency_based": _URGENCY_TEMPLATES,
}


class FallbackGenerator:
    """
    Generate phishing emails using pre-written templates
    when no LLM backend is available.
    """

    def generate(self, scenario_key: str, profile_intel: dict) -> str:
        """
        Generate a phishing email from a template.

        Args:
            scenario_key: Attack scenario type.
            profile_intel: dict from ProfileIntelligence.to_dict()

        Returns:
            Formatted email string (SUBJECT + FROM + BODY).
        """
        templates = _ALL_TEMPLATES.get(scenario_key, _CREDENTIAL_TEMPLATES)
        template = random.choice(templates)

        skills = profile_intel.get("skills", [])
        skills_short = ", ".join(skills[:3]) if skills else "core systems"

        fmt = {
            "name": profile_intel.get("name", "Team Member"),
            "role": profile_intel.get("role", "Employee"),
            "company": profile_intel.get("company", "the company"),
            "industry": profile_intel.get("company_industry", "Industry"),
            "email_domain": profile_intel.get("email_domain", "company.com"),
            "skills_short": skills_short,
            "invoice_num": f"{random.randint(10000, 99999)}",
        }

        subject = template["subject"].format(**fmt)
        sender = template["from"].format(**fmt)
        body = template["body"].format(**fmt)

        logger.info("Fallback generated email for scenario=%s", scenario_key)

        return f"SUBJECT: {subject}\nFROM: {sender}\n---\n{body}"
