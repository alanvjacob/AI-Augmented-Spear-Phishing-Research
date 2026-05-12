"""Phishing Generator Engine — Email generation pipeline."""

from .email_generator import PhishingEmailGenerator
from .personalization import PersonalizationEngine
from .attack_scenarios import ATTACK_SCENARIOS

__all__ = ["PhishingEmailGenerator", "PersonalizationEngine", "ATTACK_SCENARIOS"]
