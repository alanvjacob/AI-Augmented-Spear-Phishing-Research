"""
MITRE ATT&CK Mapper — Technique mapping and visualization data
===============================================================
Maps project activities to the MITRE ATT&CK framework and
generates data for the dashboard visualization.
"""

import logging
from config import MITRE_TECHNIQUES

logger = logging.getLogger(__name__)


class MitreMapper:
    """Maps project components to MITRE ATT&CK techniques."""

    ATTACK_CHAIN = [
        {
            "step": 1,
            "phase": "Target Identification",
            "technique_id": "T1593",
            "sub_technique_id": "T1593.001",
            "description": "Search social media (LinkedIn) for target profiles.",
            "project_component": "OSINT LinkedIn Scraper",
            "tools_used": ["Python requests", "BeautifulSoup4"],
        },
        {
            "step": 2,
            "phase": "Information Gathering",
            "technique_id": "T1589",
            "sub_technique_id": "T1589.003",
            "description": "Extract employee names, roles, skills, and activity.",
            "project_component": "Profile Parser",
            "tools_used": ["Profile Parser", "PersonalizationEngine"],
        },
        {
            "step": 3,
            "phase": "Lure Crafting",
            "technique_id": "T1598",
            "sub_technique_id": None,
            "description": "Use AI (LLM) to generate personalised phishing emails.",
            "project_component": "Email Generator + Ollama LLM",
            "tools_used": ["Ollama", "Llama 3", "Prompt Engineering"],
        },
        {
            "step": 4,
            "phase": "Delivery (Simulated)",
            "technique_id": "T1598.003",
            "sub_technique_id": "T1598.002",
            "description": "Spearphishing via link or attachment (simulated only).",
            "project_component": "Attack Scenarios",
            "tools_used": ["Scenario Templates"],
        },
    ]

    def get_technique_details(self, technique_id: str) -> dict | None:
        """Get full details for a MITRE technique."""
        # Check top-level
        if technique_id in MITRE_TECHNIQUES:
            tech = MITRE_TECHNIQUES[technique_id].copy()
            tech["id"] = technique_id
            return tech

        # Check sub-techniques
        for parent_id, parent in MITRE_TECHNIQUES.items():
            subs = parent.get("sub_techniques", {})
            if technique_id in subs:
                sub = subs[technique_id].copy()
                sub["id"] = technique_id
                sub["parent_id"] = parent_id
                sub["parent_name"] = parent["name"]
                sub["tactic"] = parent["tactic"]
                sub["url"] = parent["url"]
                return sub

        return None

    def get_attack_chain(self) -> list[dict]:
        """Return the full attack chain with technique details."""
        chain = []
        for step in self.ATTACK_CHAIN:
            enriched = step.copy()
            details = self.get_technique_details(step["technique_id"])
            if details:
                enriched["technique_name"] = details.get("name", "")
                enriched["technique_description"] = details.get("description", "")
                enriched["technique_url"] = details.get("url", "")
            chain.append(enriched)
        return chain

    def get_all_techniques(self) -> list[dict]:
        """Return all mapped techniques as a flat list."""
        techniques = []
        for tid, tech in MITRE_TECHNIQUES.items():
            entry = {
                "id": tid,
                "name": tech["name"],
                "tactic": tech["tactic"],
                "description": tech["description"],
                "url": tech["url"],
                "sub_techniques": [],
            }
            for sid, sub in tech.get("sub_techniques", {}).items():
                entry["sub_techniques"].append({
                    "id": sid,
                    "name": sub["name"],
                    "description": sub["description"],
                })
            techniques.append(entry)
        return techniques

    def get_matrix_data(self) -> dict:
        """Return data formatted for MITRE ATT&CK matrix visualization."""
        return {
            "tactic": "Reconnaissance",
            "techniques": self.get_all_techniques(),
            "attack_chain": self.get_attack_chain(),
        }
