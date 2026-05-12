"""
Phishing Detector — Email analysis and detection heuristics
============================================================
Analyzes emails for common phishing indicators and returns a
detection score with flagged indicators.
"""

import re
import logging
from dataclasses import dataclass, field, asdict

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    score: float = 0.0
    risk_level: str = "low"
    indicators: list = field(default_factory=list)
    recommendations: list = field(default_factory=list)
    summary: str = ""

    def to_dict(self):
        return asdict(self)


class PhishingDetector:
    URGENCY_KW = [
        "urgent", "immediately", "right away", "asap",
        "within 24 hours", "within 2 hours", "time-sensitive",
        "act now", "deadline", "suspended", "locked out",
        "failure to", "do not ignore",
    ]
    AUTHORITY_KW = [
        "ceo", "cfo", "cto", "president", "executive",
        "director", "management", "leadership",
    ]
    THREAT_KW = [
        "security breach", "unauthorized access", "compromised",
        "hacked", "violation", "suspended", "legal action",
    ]
    MANIPULATION_KW = [
        "confidential", "do not share", "do not discuss",
        "keep this between us", "quick favour", "quick favor",
    ]
    ACTION_KW = [
        "click here", "click the link", "click below",
        "open the attached", "download", "verify your",
        "confirm your", "update your", "reset your", "approve",
    ]

    def analyze(self, email_text: str) -> DetectionResult:
        result = DetectionResult()
        t = email_text.lower()

        self._check(t, result, self.URGENCY_KW, "Urgency Language", 8, 25,
                     "Creates time pressure to bypass rational decision-making.")
        self._check(t, result, self.AUTHORITY_KW, "Authority Impersonation", 6, 20,
                     "Leverages perceived authority to compel compliance.")
        self._check(t, result, self.THREAT_KW, "Fear / Threat Language", 8, 20,
                     "Uses fear of negative consequences to override caution.")
        self._check(t, result, self.MANIPULATION_KW, "Psychological Manipulation", 7, 15,
                     "Uses secrecy or personal appeal to isolate the target.")
        self._check(t, result, self.ACTION_KW, "Action Requests", 5, 15,
                     "Directs the target to take a specific risky action.")

        # Links
        for p in [r"PHISHING-LINK-PLACEHOLDER", r"https?://\S+", r"click\s+here"]:
            if re.search(p, email_text, re.IGNORECASE):
                result.score += 10
                result.indicators.append({
                    "category": "Suspicious Links", "severity": "high",
                    "detail": "Contains links that may lead to credential harvesting.",
                    "description": "Inspect URLs before clicking."})
                break

        # Attachments
        if re.search(r"MALICIOUS-ATTACHMENT|attached|attachment|📎", email_text, re.I):
            result.score += 10
            result.indicators.append({
                "category": "Suspicious Attachments", "severity": "high",
                "detail": "Email references file attachments.",
                "description": "Attachments may contain macros or malware."})

        # Sender
        m = re.search(r"FROM:\s*(.+)", email_text, re.I)
        if m and "<" in m.group(1):
            result.score += 5
            result.indicators.append({
                "category": "Sender Verification", "severity": "medium",
                "detail": f"Sender: {m.group(1).strip()}",
                "description": "Verify sender identity through a separate channel."})

        result.score = min(result.score, 100.0)
        if result.score >= 80:   result.risk_level = "critical"
        elif result.score >= 60: result.risk_level = "high"
        elif result.score >= 35: result.risk_level = "medium"
        else:                    result.risk_level = "low"

        result.summary = (
            f"Detection score: {result.score:.0f}/100 ({result.risk_level.upper()}) "
            f"— {len(result.indicators)} indicator(s) found.")

        result.recommendations = self._recs(result)
        return result

    def _check(self, text, result, keywords, category, per, cap, desc):
        found = [kw for kw in keywords if kw in text]
        if found:
            result.score += min(len(found) * per, cap)
            result.indicators.append({
                "category": category, "severity": "high",
                "detail": f"Found: {', '.join(found[:5])}",
                "description": desc})

    @staticmethod
    def _recs(result):
        cats = {i["category"] for i in result.indicators}
        r = []
        if "Urgency Language" in cats:
            r.append("🛡️ Pause before acting — legitimate requests rarely require immediate action.")
        if "Authority Impersonation" in cats:
            r.append("🛡️ Verify the sender through a separate communication channel.")
        if "Suspicious Links" in cats:
            r.append("🛡️ Hover over links to inspect the actual URL before clicking.")
        if "Suspicious Attachments" in cats:
            r.append("🛡️ Do not open unexpected attachments. Verify with the sender.")
        if "Psychological Manipulation" in cats:
            r.append("🛡️ Be suspicious of requests for secrecy.")
        r.append("🛡️ Report suspicious emails to your IT security team.")
        r.append("🛡️ Enable multi-factor authentication (MFA) on all accounts.")
        return r
