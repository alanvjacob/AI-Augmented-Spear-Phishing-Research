# 🔬 AI-Augmented Spear Phishing Generator

> **Computer & Network Security — Course Project**
> Leveraging OSINT data and local LLMs to generate highly customized phishing lures.

⚠️ **EDUCATIONAL / ACADEMIC USE ONLY** — This tool is built for security research and awareness training. All generated content is watermarked and uses synthetic data. No real phishing emails are sent.

---

## 📋 Project Overview

This project demonstrates how adversaries can combine **Open Source Intelligence (OSINT)** with **AI-powered language models** to create highly personalised spear phishing emails. It maps directly to the **MITRE ATT&CK Reconnaissance** tactic.

### Key Features

- **OSINT Collection** — LinkedIn profile scraping (with synthetic demo data)
- **LLM Integration** — Ollama API with Llama 3 for AI-generated content
- **Personalisation Engine** — Role/industry-aware email customisation
- **4 Attack Scenarios** — Credential harvesting, malicious attachment, authority impersonation, urgency-based
- **Detection Module** — Heuristic phishing indicator analysis with defense recommendations
- **MITRE ATT&CK Mapping** — Full technique mapping with attack chain visualisation
- **Web Dashboard** — Interactive cybersecurity-themed UI
- **CLI Interface** — Command-line tool for batch operations

---

## 🏗️ Architecture

```
┌──────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   LinkedIn   │────▶│  Profile Parser   │────▶│  Personalisation │
│   Scraper    │     │  (OSINT Intel)    │     │  Engine          │
│  (T1593.001) │     │  (T1589)          │     │                  │
└──────────────┘     └──────────────────┘     └───────┬─────────┘
                                                       │
                                                       ▼
┌──────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Detection   │◀────│  Email Generator  │◀────│  Ollama LLM     │
│  Analysis    │     │  (T1598)          │     │  (Llama 3)      │
│  + Defense   │     │                   │     │                  │
└──────────────┘     └──────────────────┘     └─────────────────┘
```

---

## 🚀 Setup & Installation

### Prerequisites

- **Python 3.10+**
- **Ollama** (optional — falls back to templates without it)

### Step 1: Clone & Install

```bash
cd "computer and network security project"
pip install -r requirements.txt
```

### Step 2: Install Ollama (Optional)

```bash
# Download from https://ollama.com/
# Then pull a model:
ollama pull llama3.2
```

### Step 3: Run

```bash
# Web Dashboard
python app.py

# CLI Demo
python main.py --demo

# Specific profile
python main.py --profile profile_001 --scenario credential_harvesting
```

---

## 💻 Usage

### Web Dashboard

```bash
python app.py
# Open http://127.0.0.1:5000
```

1. Select a target profile from the OSINT panel
2. Choose an attack scenario (or let it auto-select)
3. Click **Generate** to create a personalised phishing email
4. Review the detection analysis and defense recommendations
5. Explore the MITRE ATT&CK mapping section

### CLI

```bash
python main.py --help          # Show all commands
python main.py --list          # List demo profiles
python main.py --scenarios     # List attack scenarios
python main.py --mitre         # Show MITRE mapping
python main.py --demo          # Full demonstration
```

---

## 🗺️ MITRE ATT&CK Mapping

| Technique ID | Name | Tactic | Project Component |
|---|---|---|---|
| T1593.001 | Search Open Websites / Social Media | Reconnaissance | LinkedIn Scraper |
| T1589 | Gather Victim Identity Information | Reconnaissance | Profile Parser |
| T1589.003 | Employee Names | Reconnaissance | Profile Parser |
| T1598 | Phishing for Information | Reconnaissance | Email Generator |
| T1598.002 | Spearphishing Attachment | Reconnaissance | Attachment Scenario |
| T1598.003 | Spearphishing Link | Reconnaissance | Credential Harvesting |

---

## 📂 Project Structure

```
├── config.py                    # Configuration & constants
├── main.py                      # CLI entry point
├── app.py                       # Flask web dashboard
├── requirements.txt             # Python dependencies
│
├── osint/                       # OSINT Collector
│   ├── linkedin_scraper.py      # LinkedIn profile scraper
│   ├── profile_parser.py        # Profile data parser
│   └── demo_profiles.json       # Synthetic demo profiles
│
├── llm/                         # LLM Integration
│   ├── ollama_client.py         # Ollama API wrapper
│   ├── prompt_templates.py      # Prompt engineering
│   └── fallback_generator.py    # Template fallback
│
├── generator/                   # Phishing Generator
│   ├── email_generator.py       # Core pipeline
│   ├── personalization.py       # Context-aware targeting
│   └── attack_scenarios.py      # Scenario definitions
│
├── defense/                     # Defense Module
│   ├── detector.py              # Phishing detector
│   └── mitre_mapping.py         # MITRE ATT&CK mapping
│
├── templates/                   # Flask HTML templates
│   ├── index.html               # Main dashboard
│   └── report.html              # Report page
│
└── static/                      # Web assets
    ├── css/styles.css            # Dashboard styling
    └── js/dashboard.js           # Dashboard interactivity
```

---

## ⚖️ Ethical Disclaimer

This project is developed **exclusively for educational and academic purposes** as part of a Computer & Network Security course. It demonstrates the threat of AI-augmented social engineering to help defenders understand and mitigate these attacks.

**Rules of engagement:**
- ✅ All generated emails include `[SIMULATED]` watermarks
- ✅ All profile data is **synthetic/fictional**
- ✅ No real phishing emails are ever sent
- ✅ No actual malware or exploit payloads are generated
- ❌ Do NOT use this tool for real phishing attacks
- ❌ Do NOT remove watermarks or disclaimers

---

## 📚 References

- [MITRE ATT&CK — Reconnaissance](https://attack.mitre.org/tactics/TA0043/)
- [T1598 — Phishing for Information](https://attack.mitre.org/techniques/T1598/)
- [T1593 — Search Open Websites/Domains](https://attack.mitre.org/techniques/T1593/)
- [Ollama Documentation](https://ollama.com/)
- [NIST Phishing Guidance](https://www.nist.gov/itl/smallbusinesscyber/guidance-topic/phishing)

---

*Built for academic research — Computer & Network Security Project*
