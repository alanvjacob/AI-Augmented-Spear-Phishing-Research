"""
LinkedIn Profile Scraper — OSINT Collector
==========================================
Educational implementation demonstrating how adversaries perform
reconnaissance via social media (MITRE ATT&CK T1593.001).

⚠️  DISCLAIMER: This module is for EDUCATIONAL PURPOSES ONLY.
    Scraping LinkedIn violates their Terms of Service.
    By default, this module loads SYNTHETIC demo profiles.
    Live scraping is disabled unless explicitly enabled.
"""

import json
import os
import time
import random
import logging
from pathlib import Path

import requests
from bs4 import BeautifulSoup

from config import (
    USE_DEMO_PROFILES,
    SCRAPER_DELAY_MIN,
    SCRAPER_DELAY_MAX,
    SCRAPER_USER_AGENT,
)

logger = logging.getLogger(__name__)

DEMO_PROFILES_PATH = Path(__file__).parent / "demo_profiles.json"


class LinkedInScraper:
    """
    Scrapes public LinkedIn profile data for OSINT reconnaissance.

    MITRE ATT&CK Mapping:
        - T1593.001  Search Open Websites / Social Media
        - T1589.003  Gather Victim Identity / Employee Names

    By default operates in DEMO MODE using synthetic profiles.
    """

    def __init__(self, use_demo: bool = USE_DEMO_PROFILES):
        self.use_demo = use_demo
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": SCRAPER_USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        })
        self._demo_profiles: list[dict] | None = None
        logger.info(
            "LinkedInScraper initialised — mode=%s",
            "DEMO" if self.use_demo else "LIVE (educational)",
        )

    # ── Demo Profile Loading ─────────────────────────────────────

    def _load_demo_profiles(self) -> list[dict]:
        """Load synthetic demo profiles from JSON file."""
        if self._demo_profiles is None:
            with open(DEMO_PROFILES_PATH, "r", encoding="utf-8") as f:
                self._demo_profiles = json.load(f)
            logger.info("Loaded %d demo profiles", len(self._demo_profiles))
        return self._demo_profiles

    def get_demo_profiles(self) -> list[dict]:
        """Return all demo profiles."""
        return self._load_demo_profiles()

    def get_demo_profile_by_id(self, profile_id: str) -> dict | None:
        """Return a single demo profile by its ID."""
        profiles = self._load_demo_profiles()
        for p in profiles:
            if p["id"] == profile_id:
                return p
        return None

    # ── Live Scraping (Educational) ──────────────────────────────

    def scrape_profile(self, url: str) -> dict | None:
        """
        Scrape a public LinkedIn profile page.

        ⚠️  Educational implementation only.
            LinkedIn actively blocks automated scraping.
            This will likely return limited or no data on real profiles.

        Args:
            url: LinkedIn profile URL (e.g. https://www.linkedin.com/in/username)

        Returns:
            dict with extracted profile fields, or None on failure.
        """
        if self.use_demo:
            logger.warning(
                "DEMO MODE active — returning random demo profile instead of scraping."
            )
            profiles = self._load_demo_profiles()
            return random.choice(profiles)

        logger.info("Attempting to scrape: %s", url)
        logger.warning(
            "⚠️  Live scraping is for EDUCATIONAL DEMONSTRATION only. "
            "LinkedIn ToS prohibits automated data extraction."
        )

        # Polite delay to mimic human behaviour
        delay = random.uniform(SCRAPER_DELAY_MIN, SCRAPER_DELAY_MAX)
        logger.info("Waiting %.1fs before request (rate-limiting)...", delay)
        time.sleep(delay)

        try:
            resp = self.session.get(url, timeout=15)
            resp.raise_for_status()
        except requests.RequestException as exc:
            logger.error("Request failed: %s", exc)
            return None

        return self._parse_html(resp.text, url)

    def _parse_html(self, html: str, source_url: str) -> dict:
        """
        Parse raw HTML from a LinkedIn profile page.

        LinkedIn's public profile pages have limited data compared to
        authenticated views.  This parser extracts what is available
        from the unauthenticated HTML.
        """
        soup = BeautifulSoup(html, "html.parser")

        # Attempt to extract basic information from public profile HTML
        profile: dict = {
            "id": f"scraped_{hash(source_url) % 100000:05d}",
            "profile_url": source_url,
            "name": self._extract_text(soup, "h1"),
            "headline": self._extract_text(
                soup, ".top-card-layout__headline"
            ),
            "location": self._extract_text(
                soup, ".top-card__subline-item"
            ),
            "company": "",
            "company_industry": "",
            "role": "",
            "seniority": "Unknown",
            "education": [],
            "skills": [],
            "recent_posts": [],
            "connections": 0,
            "email_domain": "",
        }

        # Try to extract company from experience section
        exp_section = soup.find("section", {"id": "experience"})
        if exp_section:
            company_el = exp_section.find(
                "span", class_="experience-item__subtitle"
            )
            if company_el:
                profile["company"] = company_el.get_text(strip=True)

        # Try to extract skills
        skills_section = soup.find("section", {"id": "skills"})
        if skills_section:
            skill_items = skills_section.find_all(
                "span", class_="skill-card-section__skill-name"
            )
            profile["skills"] = [s.get_text(strip=True) for s in skill_items]

        logger.info("Extracted profile: %s", profile.get("name", "Unknown"))
        return profile

    @staticmethod
    def _extract_text(soup: BeautifulSoup, selector: str) -> str:
        """Safely extract text from a CSS selector."""
        el = soup.select_one(selector)
        return el.get_text(strip=True) if el else ""

    # ── Utility ──────────────────────────────────────────────────

    def list_available_profiles(self) -> list[dict]:
        """
        List all available profiles (demo or previously scraped).
        Returns a list of dicts with id, name, headline, company.
        """
        profiles = self._load_demo_profiles()
        return [
            {
                "id": p["id"],
                "name": p["name"],
                "headline": p["headline"],
                "company": p["company"],
            }
            for p in profiles
        ]
