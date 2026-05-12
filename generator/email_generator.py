"""
Phishing Email Generator — Core Pipeline
=========================================
Orchestrates the full pipeline:
  OSINT Profile → Personalization → Prompt Engineering → LLM → Post-Processing

MITRE ATT&CK: T1598 — Phishing for Information
"""

import logging
import re
from datetime import datetime

from config import WATERMARK_BANNER, DISCLAIMER
from llm.ollama_client import OllamaClient
from llm.prompt_templates import PromptBuilder
from llm.fallback_generator import FallbackGenerator
from generator.personalization import PersonalizationEngine
from generator.attack_scenarios import get_scenario

logger = logging.getLogger(__name__)


class PhishingEmailGenerator:
    """
    Main orchestrator for generating AI-augmented phishing emails.

    Pipeline:
        1. Parse profile intelligence
        2. Personalize (recommend scenario, build context)
        3. Construct LLM prompt
        4. Generate via Ollama (or fallback to templates)
        5. Post-process: add watermarks, extract metadata
    """

    def __init__(self):
        self.ollama = OllamaClient()
        self.prompt_builder = PromptBuilder()
        self.fallback = FallbackGenerator()
        self.personalizer = PersonalizationEngine()
        self._llm_available = None

    @property
    def llm_available(self) -> bool:
        if self._llm_available is None:
            self._llm_available = self.ollama.check_connection()
        return self._llm_available

    # ── Main Generation ──────────────────────────────────────────

    def generate(
        self,
        profile_intel: dict,
        scenario_key: str | None = None,
        use_llm: bool = True,
    ) -> dict:
        """
        Generate a spear phishing email for the given profile.

        Args:
            profile_intel: dict from ProfileIntelligence.to_dict()
            scenario_key:  Attack scenario (auto-selected if None)
            use_llm:       Whether to attempt LLM generation

        Returns:
            dict with keys:
                - raw_email: the generated email text
                - subject, sender, body: parsed components
                - scenario: selected scenario metadata
                - mitre_technique: MITRE ATT&CK mapping
                - personalization: personalization summary
                - watermarked_email: email with educational watermarks
                - generation_method: "llm" or "template"
                - timestamp: generation timestamp
        """
        # 1. Personalize
        personalization = self.personalizer.build_personalization_summary(
            profile_intel
        )
        if scenario_key is None:
            scenario_key = personalization["recommended_scenario"]
            logger.info("Auto-selected scenario: %s", scenario_key)

        scenario = get_scenario(scenario_key)

        # 2. Generate
        if use_llm and self.llm_available:
            raw_email = self._generate_with_llm(scenario_key, profile_intel)
            method = "llm"
        else:
            raw_email = self._generate_with_fallback(
                scenario_key, profile_intel
            )
            method = "template"

        # 3. Parse
        parsed = self._parse_email(raw_email)

        # 4. Watermark
        watermarked = self._add_watermarks(raw_email)

        # 5. Build result
        result = {
            "raw_email": raw_email,
            "subject": parsed.get("subject", ""),
            "sender": parsed.get("from", ""),
            "body": parsed.get("body", ""),
            "scenario": {
                "key": scenario_key,
                "name": scenario["name"],
                "description": scenario["description"],
            },
            "mitre_technique": {
                "id": scenario["mitre_technique"],
                "name": scenario["mitre_name"],
                "tactic": scenario["tactic"],
            },
            "personalization": personalization,
            "watermarked_email": watermarked,
            "generation_method": method,
            "timestamp": datetime.now().isoformat(),
            "target_name": profile_intel.get("name", "Unknown"),
            "target_company": profile_intel.get("company", "Unknown"),
        }

        logger.info(
            "Generated email for %s via %s — scenario: %s",
            result["target_name"],
            method,
            scenario_key,
        )

        return result

    # ── Private helpers ──────────────────────────────────────────

    def _generate_with_llm(
        self, scenario_key: str, profile_intel: dict
    ) -> str:
        """Generate email via Ollama LLM."""
        prompt = self.prompt_builder.build(scenario_key, profile_intel)
        system_prompt = self.prompt_builder.system_prompt

        try:
            return self.ollama.generate(
                prompt=prompt, system_prompt=system_prompt
            )
        except RuntimeError:
            logger.warning("LLM failed — falling back to templates")
            return self._generate_with_fallback(scenario_key, profile_intel)

    def _generate_with_fallback(
        self, scenario_key: str, profile_intel: dict
    ) -> str:
        """Generate email via template fallback."""
        return self.fallback.generate(scenario_key, profile_intel)

    @staticmethod
    def _parse_email(raw: str) -> dict:
        """Parse raw email text into subject, from, and body."""
        result = {"subject": "", "from": "", "body": ""}

        lines = raw.strip().split("\n")
        body_start = 0

        for i, line in enumerate(lines):
            if line.upper().startswith("SUBJECT:"):
                result["subject"] = line.split(":", 1)[1].strip()
            elif line.upper().startswith("FROM:"):
                result["from"] = line.split(":", 1)[1].strip()
            elif line.strip() == "---":
                body_start = i + 1
                break

        if body_start > 0:
            result["body"] = "\n".join(lines[body_start:]).strip()
        elif result["subject"]:
            # No separator found, treat everything after FROM as body
            for i, line in enumerate(lines):
                if line.upper().startswith("FROM:"):
                    result["body"] = "\n".join(lines[i + 1:]).strip()
                    break

        return result

    @staticmethod
    def _add_watermarks(raw_email: str) -> str:
        """Add educational watermarks and disclaimer to the email."""
        lines = [
            "╔══════════════════════════════════════════════════════════╗",
            f"║  {WATERMARK_BANNER}  ║",
            "╚══════════════════════════════════════════════════════════╝",
            "",
            raw_email,
            "",
            "─" * 60,
            DISCLAIMER,
            "─" * 60,
        ]
        return "\n".join(lines)
