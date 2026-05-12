"""
Flask Web Dashboard — AI-Augmented Spear Phishing Generator
============================================================
Serves the interactive web dashboard for visualizing the
OSINT → LLM → Phishing pipeline and MITRE ATT&CK mappings.
"""

from flask import Flask, render_template, request, jsonify

from config import FLASK_HOST, FLASK_PORT, FLASK_DEBUG, DISCLAIMER
from osint.linkedin_scraper import LinkedInScraper
from osint.profile_parser import ProfileParser
from generator.email_generator import PhishingEmailGenerator
from generator.attack_scenarios import get_all_scenarios
from defense.detector import PhishingDetector
from defense.mitre_mapping import MitreMapper

app = Flask(__name__)

# Shared instances
scraper = LinkedInScraper()
parser = ProfileParser()
generator = PhishingEmailGenerator()
detector = PhishingDetector()
mapper = MitreMapper()


# ── Pages ────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/report")
def report():
    return render_template("report.html")


# ── API Endpoints ────────────────────────────────────────────────

@app.route("/api/profiles", methods=["GET"])
def api_profiles():
    """List all available demo profiles."""
    profiles = scraper.get_demo_profiles()
    enriched = []
    for p in profiles:
        intel = parser.parse(p)
        enriched.append(intel.to_dict())
    return jsonify({"profiles": enriched})


@app.route("/api/scenarios", methods=["GET"])
def api_scenarios():
    """List all attack scenarios."""
    return jsonify({"scenarios": get_all_scenarios()})


@app.route("/api/generate", methods=["POST"])
def api_generate():
    """Generate a phishing email."""
    data = request.get_json()
    profile_id = data.get("profile_id")
    scenario_key = data.get("scenario")

    profile = scraper.get_demo_profile_by_id(profile_id)
    if not profile:
        return jsonify({"error": f"Profile {profile_id} not found"}), 404

    intel = parser.parse(profile)
    result = generator.generate(intel.to_dict(), scenario_key=scenario_key)

    # Also run detection
    detection = detector.analyze(result["raw_email"])
    result["detection"] = detection.to_dict()

    return jsonify(result)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """Analyze an email for phishing indicators."""
    data = request.get_json()
    email_text = data.get("email_text", "")

    if not email_text.strip():
        return jsonify({"error": "No email text provided"}), 400

    detection = detector.analyze(email_text)
    return jsonify(detection.to_dict())


@app.route("/api/mitre", methods=["GET"])
def api_mitre():
    """Get MITRE ATT&CK mapping data."""
    return jsonify(mapper.get_matrix_data())


@app.route("/api/status", methods=["GET"])
def api_status():
    """Check system status (LLM availability, etc.)."""
    llm_ok = generator.llm_available
    return jsonify({
        "llm_available": llm_ok,
        "llm_model": generator.ollama.model if llm_ok else None,
        "mode": "LLM" if llm_ok else "Template Fallback",
        "profiles_loaded": len(scraper.get_demo_profiles()),
        "disclaimer": DISCLAIMER,
    })


# ── Run ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n[*] AI-Augmented Spear Phishing Generator - Web Dashboard")
    print(f"    -> http://{FLASK_HOST}:{FLASK_PORT}")
    print("    [!] EDUCATIONAL / ACADEMIC USE ONLY\n")
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
