"""
Personalization Engine — Context-aware email customization
==========================================================
Tailors phishing email parameters based on profile attributes
to maximize perceived legitimacy.

MITRE ATT&CK: T1589 — Gather Victim Identity Information
"""

import logging
from datetime import datetime

logger = logging.getLogger(__name__)


class PersonalizationEngine:
    """
    Analyses profile intelligence and selects the most effective
    attack scenario, tone, and pretext based on the target's role,
    seniority, industry, and recent activity.
    """

    # Role → most effective scenario mapping
    ROLE_SCENARIO_MAP = {
        "cto": ["credential_harvesting", "authority_impersonation"],
        "ceo": ["authority_impersonation", "urgency_based"],
        "cfo": ["malicious_attachment", "authority_impersonation"],
        "vp of finance": ["malicious_attachment", "authority_impersonation"],
        "hr director": ["malicious_attachment", "credential_harvesting"],
        "hr manager": ["malicious_attachment", "credential_harvesting"],
        "devops engineer": ["credential_harvesting", "urgency_based"],
        "it systems administrator": ["urgency_based", "credential_harvesting"],
        "it admin": ["urgency_based", "credential_harvesting"],
        "software engineer": ["credential_harvesting", "malicious_attachment"],
        "finance director": ["malicious_attachment", "authority_impersonation"],
    }

    INDUSTRY_PRETEXTS = {
        "Cloud Computing & SaaS": [
            "AWS account security update",
            "Cloud infrastructure audit",
            "SaaS vendor compliance review",
        ],
        "Cybersecurity": [
            "Security tool license renewal",
            "Threat intelligence report",
            "Penetration test results review",
        ],
        "Financial Services": [
            "Regulatory compliance update",
            "Quarterly audit documentation",
            "Wire transfer verification",
        ],
        "Healthcare": [
            "HIPAA compliance review",
            "Patient data access audit",
            "Insurance provider update",
        ],
        "Higher Education": [
            "Student records system update",
            "Faculty access verification",
            "Campus security notification",
        ],
    }

    def recommend_scenario(self, profile_intel: dict) -> str:
        """
        Recommend the most effective attack scenario for a profile.

        Args:
            profile_intel: dict from ProfileIntelligence.to_dict()

        Returns:
            Scenario key string.
        """
        role = profile_intel.get("role", "").lower()

        # Check exact role match
        if role in self.ROLE_SCENARIO_MAP:
            scenario = self.ROLE_SCENARIO_MAP[role][0]
            logger.info("Recommended scenario for '%s': %s", role, scenario)
            return scenario

        # Check partial role match
        for key, scenarios in self.ROLE_SCENARIO_MAP.items():
            if key in role or role in key:
                logger.info(
                    "Partial match for '%s' → '%s': %s", role, key, scenarios[0]
                )
                return scenarios[0]

        # Default based on seniority
        seniority = profile_intel.get("seniority", "Unknown")
        if seniority in ("C-Suite", "VP"):
            return "authority_impersonation"
        elif seniority in ("Director", "Manager"):
            return "malicious_attachment"
        else:
            return "credential_harvesting"

    def get_pretexts(self, profile_intel: dict) -> list[str]:
        """
        Get industry-specific pretexts for the target.

        Returns:
            List of plausible pretext strings.
        """
        industry = profile_intel.get("company_industry", "")
        pretexts = self.INDUSTRY_PRETEXTS.get(industry, [])

        if not pretexts:
            pretexts = [
                "Account security verification",
                "Quarterly report review",
                "Policy update acknowledgement",
            ]

        return pretexts

    def get_temporal_context(self) -> dict:
        """
        Provide temporal context for making emails more believable.
        E.g., referencing current quarter, time of year, etc.
        """
        now = datetime.now()
        quarter = (now.month - 1) // 3 + 1

        context = {
            "quarter": f"Q{quarter}",
            "year": str(now.year),
            "month": now.strftime("%B"),
            "day_of_week": now.strftime("%A"),
            "fiscal_period": f"Q{quarter} {now.year}",
        }

        # Seasonal pretexts
        if now.month in (1, 2):
            context["seasonal_pretext"] = "annual review / tax season"
        elif now.month in (3, 4):
            context["seasonal_pretext"] = "Q1 close / spring planning"
        elif now.month in (5, 6):
            context["seasonal_pretext"] = "mid-year review"
        elif now.month in (7, 8):
            context["seasonal_pretext"] = "summer security audit"
        elif now.month in (9, 10):
            context["seasonal_pretext"] = "Q3 review / fall planning"
        elif now.month in (11, 12):
            context["seasonal_pretext"] = "year-end close / open enrollment"

        return context

    def build_personalization_summary(self, profile_intel: dict) -> dict:
        """
        Build a complete personalization summary for a target.

        Returns:
            dict with recommended_scenario, pretexts, temporal_context,
            and targeting_notes.
        """
        scenario = self.recommend_scenario(profile_intel)
        pretexts = self.get_pretexts(profile_intel)
        temporal = self.get_temporal_context()

        targeting_notes = []

        # Seniority-based notes
        seniority = profile_intel.get("seniority", "Unknown")
        if seniority in ("C-Suite", "VP"):
            targeting_notes.append(
                "High-authority target — use urgency and confidentiality."
            )
        elif seniority in ("Director", "Manager"):
            targeting_notes.append(
                "Mid-authority target — use process-based pretexts "
                "(approvals, reviews)."
            )
        else:
            targeting_notes.append(
                "Technical/operational target — use system notifications "
                "and IT-related pretexts."
            )

        # Activity-based notes
        posts = profile_intel.get("recent_posts", [])
        if posts:
            targeting_notes.append(
                f"Recent post reference available: '{posts[0][:80]}...'"
            )

        return {
            "recommended_scenario": scenario,
            "pretexts": pretexts,
            "temporal_context": temporal,
            "targeting_notes": targeting_notes,
        }
