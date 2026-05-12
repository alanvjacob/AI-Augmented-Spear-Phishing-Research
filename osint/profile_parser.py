"""
Profile Parser — Structure and enrich OSINT profile data.
==========================================================
Parses raw profile data into a standardised intelligence format
and calculates an "information richness" score that estimates
how exploitable the gathered data is for social engineering.

MITRE ATT&CK: T1589 — Gather Victim Identity Information
"""

import logging
from dataclasses import dataclass, field, asdict

logger = logging.getLogger(__name__)

SENIORITY_WEIGHTS = {
    "C-Suite": 5,
    "VP": 4,
    "Director": 3,
    "Manager": 2,
    "Mid-Level": 1,
    "Entry-Level": 0,
    "Unknown": 0,
}


@dataclass
class ProfileIntelligence:
    """Structured intelligence extracted from a raw OSINT profile."""

    # Identity
    name: str = ""
    role: str = ""
    seniority: str = "Unknown"
    company: str = ""
    company_industry: str = ""
    location: str = ""

    # Professional
    skills: list[str] = field(default_factory=list)
    education: list[dict] = field(default_factory=list)
    connections: int = 0

    # Social / Behavioural
    recent_posts: list[str] = field(default_factory=list)
    interests: list[str] = field(default_factory=list)

    # Meta
    email_domain: str = ""
    profile_url: str = ""
    profile_id: str = ""

    # Computed
    information_richness: float = 0.0
    exploitability_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class ProfileParser:
    """
    Transforms raw profile dicts into structured ProfileIntelligence objects
    and computes an information-richness / exploitability score.
    """

    def parse(self, raw: dict) -> ProfileIntelligence:
        """
        Parse a raw profile dictionary into ProfileIntelligence.

        Args:
            raw: dict from LinkedInScraper or demo_profiles.json

        Returns:
            ProfileIntelligence dataclass instance.
        """
        intel = ProfileIntelligence(
            name=raw.get("name", ""),
            role=raw.get("role", raw.get("headline", "")),
            seniority=raw.get("seniority", "Unknown"),
            company=raw.get("company", ""),
            company_industry=raw.get("company_industry", ""),
            location=raw.get("location", ""),
            skills=raw.get("skills", []),
            education=raw.get("education", []),
            connections=raw.get("connections", 0),
            recent_posts=raw.get("recent_posts", []),
            email_domain=raw.get("email_domain", ""),
            profile_url=raw.get("profile_url", ""),
            profile_id=raw.get("id", ""),
        )

        # Derive interests from skills and posts
        intel.interests = self._derive_interests(intel)

        # Compute exploitability
        intel.information_richness = self._compute_richness(intel)
        intel.exploitability_notes = self._compute_exploitability(intel)

        logger.info(
            "Parsed profile: %s | richness=%.1f%%",
            intel.name,
            intel.information_richness,
        )
        return intel

    # ── Private helpers ──────────────────────────────────────────

    def _derive_interests(self, intel: ProfileIntelligence) -> list[str]:
        """Derive likely interests from skills and post content."""
        interests: list[str] = []

        tech_keywords = {
            "cloud", "kubernetes", "aws", "docker", "devops",
            "machine learning", "ai", "python", "security",
        }
        finance_keywords = {
            "finance", "accounting", "budgeting", "sap", "revenue",
        }
        hr_keywords = {
            "talent", "recruitment", "benefits", "diversity", "compliance",
        }

        skill_lower = {s.lower() for s in intel.skills}

        if skill_lower & tech_keywords:
            interests.append("Technology & Engineering")
        if skill_lower & finance_keywords:
            interests.append("Finance & Accounting")
        if skill_lower & hr_keywords:
            interests.append("Human Resources")
        if intel.seniority in ("C-Suite", "VP", "Director"):
            interests.append("Leadership & Strategy")

        return interests

    def _compute_richness(self, intel: ProfileIntelligence) -> float:
        """
        Compute an information-richness score (0–100).
        Higher = more personal data available = easier to personalise.
        """
        score = 0.0
        max_score = 100.0

        # Name available (10)
        if intel.name:
            score += 10

        # Role / headline (10)
        if intel.role:
            score += 10

        # Company (10)
        if intel.company:
            score += 10

        # Industry (5)
        if intel.company_industry:
            score += 5

        # Seniority known (10)
        if intel.seniority != "Unknown":
            score += 10

        # Skills — up to 15 pts
        score += min(len(intel.skills) * 2, 15)

        # Education — up to 10 pts
        score += min(len(intel.education) * 5, 10)

        # Recent posts — up to 20 pts (high value for personalisation)
        score += min(len(intel.recent_posts) * 7, 20)

        # Email domain (10)
        if intel.email_domain:
            score += 10

        return min(score, max_score)

    def _compute_exploitability(
        self, intel: ProfileIntelligence
    ) -> list[str]:
        """
        Return notes about how a threat actor could exploit the profile data.
        Educational analysis only.
        """
        notes: list[str] = []

        seniority_weight = SENIORITY_WEIGHTS.get(intel.seniority, 0)

        if seniority_weight >= 4:
            notes.append(
                f"High-value target: {intel.seniority} role has authority "
                "to approve financial transactions or access sensitive data."
            )

        if intel.recent_posts:
            notes.append(
                "Recent social media activity provides timely context "
                "for crafting believable pretexts."
            )

        if intel.email_domain:
            notes.append(
                f"Email domain ({intel.email_domain}) can be used to "
                "forge sender addresses or craft look-alike domains."
            )

        if len(intel.skills) >= 5:
            notes.append(
                "Rich skill data allows technical lures to be tailored "
                "to the target's specific expertise."
            )

        if intel.company_industry:
            notes.append(
                f"Industry ({intel.company_industry}) enables "
                "industry-specific phishing pretexts."
            )

        return notes
