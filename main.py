"""
AI-Augmented Spear Phishing Generator — CLI Entry Point
========================================================
Command-line interface for the phishing research tool.

Usage:
    python main.py --demo              Run full demo with all profiles
    python main.py --list              List available profiles
    python main.py --profile ID        Generate for specific profile
    python main.py --scenario KEY      Use specific attack scenario
    python main.py --detect            Analyze last generated email
"""

import argparse
import json
import sys
import logging

from config import WATERMARK_BANNER, DISCLAIMER, logger
from osint.linkedin_scraper import LinkedInScraper
from osint.profile_parser import ProfileParser
from generator.email_generator import PhishingEmailGenerator
from generator.attack_scenarios import get_all_scenarios
from defense.detector import PhishingDetector
from defense.mitre_mapping import MitreMapper

# ANSI color codes for terminal output
class C:
    HEADER  = "\033[95m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"


def print_banner():
    banner = f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════════════════╗
║         AI-AUGMENTED SPEAR PHISHING GENERATOR               ║
║         Computer & Network Security Research Tool            ║
╠══════════════════════════════════════════════════════════════╣
║  MITRE ATT&CK: Reconnaissance (T1598, T1593, T1589)        ║
║  Framework: OSINT → LLM → Personalised Phishing Lures      ║
╚══════════════════════════════════════════════════════════════╝{C.RESET}

{C.YELLOW}{C.BOLD}⚠️  EDUCATIONAL / ACADEMIC USE ONLY{C.RESET}
{C.DIM}{DISCLAIMER}{C.RESET}
"""
    print(banner)


def list_profiles(scraper: LinkedInScraper):
    profiles = scraper.list_available_profiles()
    print(f"\n{C.CYAN}{C.BOLD}Available Target Profiles:{C.RESET}\n")
    for p in profiles:
        print(f"  {C.GREEN}[{p['id']}]{C.RESET} {C.BOLD}{p['name']}{C.RESET}")
        print(f"    {C.DIM}{p['headline']}{C.RESET}")
        print(f"    {C.DIM}Company: {p['company']}{C.RESET}\n")


def list_scenarios():
    scenarios = get_all_scenarios()
    print(f"\n{C.CYAN}{C.BOLD}Attack Scenarios:{C.RESET}\n")
    for s in scenarios:
        print(f"  {C.GREEN}[{s['key']}]{C.RESET} {C.BOLD}{s['name']}{C.RESET}")
        print(f"    {C.DIM}MITRE: {s['mitre_technique']} — {s['mitre_name']}{C.RESET}")
        print(f"    {C.DIM}{s['description']}{C.RESET}\n")


def run_generation(profile_data: dict, scenario_key: str = None):
    parser = ProfileParser()
    intel = parser.parse(profile_data)

    print(f"\n{C.CYAN}{'─'*60}{C.RESET}")
    print(f"{C.BOLD}Target: {intel.name}{C.RESET}")
    print(f"  Role: {intel.role} at {intel.company}")
    print(f"  Seniority: {intel.seniority}")
    print(f"  Industry: {intel.company_industry}")
    print(f"  Info Richness: {C.YELLOW}{intel.information_richness:.0f}%{C.RESET}")
    print(f"{C.CYAN}{'─'*60}{C.RESET}")

    # Show exploitability notes
    if intel.exploitability_notes:
        print(f"\n{C.YELLOW}{C.BOLD}Exploitability Analysis:{C.RESET}")
        for note in intel.exploitability_notes:
            print(f"  {C.DIM}• {note}{C.RESET}")

    # Generate email
    gen = PhishingEmailGenerator()
    print(f"\n{C.CYAN}Generating phishing email...{C.RESET}")

    result = gen.generate(intel.to_dict(), scenario_key=scenario_key)

    # Display result
    print(f"\n{C.GREEN}{C.BOLD}═══ Generated Email ═══{C.RESET}\n")
    print(f"  {C.BOLD}Method:{C.RESET}   {result['generation_method'].upper()}")
    print(f"  {C.BOLD}Scenario:{C.RESET} {result['scenario']['name']}")
    print(f"  {C.BOLD}MITRE:{C.RESET}    {result['mitre_technique']['id']} — {result['mitre_technique']['name']}")
    print()
    print(result["watermarked_email"])

    # Run detection
    print(f"\n{C.CYAN}{C.BOLD}═══ Detection Analysis ═══{C.RESET}\n")
    detector = PhishingDetector()
    detection = detector.analyze(result["raw_email"])

    color = C.RED if detection.risk_level in ("critical", "high") else C.YELLOW
    print(f"  {C.BOLD}Score:{C.RESET}      {color}{detection.score:.0f}/100{C.RESET}")
    print(f"  {C.BOLD}Risk Level:{C.RESET} {color}{detection.risk_level.upper()}{C.RESET}")

    print(f"\n  {C.BOLD}Indicators:{C.RESET}")
    for ind in detection.indicators:
        sev_color = C.RED if ind["severity"] == "high" else C.YELLOW
        print(f"    {sev_color}[{ind['severity'].upper()}]{C.RESET} {ind['category']}")
        print(f"    {C.DIM}{ind['detail']}{C.RESET}")

    print(f"\n  {C.BOLD}Defense Recommendations:{C.RESET}")
    for rec in detection.recommendations:
        print(f"    {rec}")

    return result


def show_mitre_mapping():
    mapper = MitreMapper()
    chain = mapper.get_attack_chain()

    print(f"\n{C.CYAN}{C.BOLD}═══ MITRE ATT&CK Attack Chain ═══{C.RESET}\n")
    for step in chain:
        print(f"  {C.GREEN}Step {step['step']}: {step['phase']}{C.RESET}")
        print(f"    Technique: {C.BOLD}{step['technique_id']}{C.RESET} — {step.get('technique_name', '')}")
        print(f"    Component: {step['project_component']}")
        print(f"    {C.DIM}{step['description']}{C.RESET}\n")


def main():
    parser = argparse.ArgumentParser(
        description="AI-Augmented Spear Phishing Generator (Educational)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--demo", action="store_true", help="Run full demo")
    parser.add_argument("--list", action="store_true", help="List profiles")
    parser.add_argument("--scenarios", action="store_true", help="List scenarios")
    parser.add_argument("--profile", type=str, help="Profile ID to target")
    parser.add_argument("--scenario", type=str, help="Attack scenario key")
    parser.add_argument("--mitre", action="store_true", help="Show MITRE mapping")
    parser.add_argument("--quiet", action="store_true", help="Reduce output")

    args = parser.parse_args()

    if args.quiet:
        logging.getLogger().setLevel(logging.WARNING)

    print_banner()
    scraper = LinkedInScraper()

    if args.list:
        list_profiles(scraper)
        return

    if args.scenarios:
        list_scenarios()
        return

    if args.mitre:
        show_mitre_mapping()
        return

    if args.profile:
        profile = scraper.get_demo_profile_by_id(args.profile)
        if not profile:
            print(f"{C.RED}Profile '{args.profile}' not found.{C.RESET}")
            list_profiles(scraper)
            return
        run_generation(profile, scenario_key=args.scenario)
        return

    if args.demo:
        profiles = scraper.get_demo_profiles()
        print(f"\n{C.CYAN}Running demo with {len(profiles)} profiles...{C.RESET}\n")
        for profile in profiles[:3]:  # Demo with first 3
            run_generation(profile)
            print(f"\n{'='*70}\n")
        show_mitre_mapping()
        return

    # Default: interactive
    print("Use --help for usage information, or --demo for a full demonstration.\n")
    list_profiles(scraper)
    list_scenarios()


if __name__ == "__main__":
    main()
