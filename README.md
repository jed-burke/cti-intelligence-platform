# CTI Intelligence Platform

A multi-domain open-source intelligence platform covering cyber threat intelligence, AI risk, and compute competition. Collects and structures reporting from live feeds, generates AI-powered analyst notes, and delivers prioritized briefings through a Streamlit web portal.

---

## Domains

| Domain | Cadence | Focus |
|---|---|---|
| **CTI** | Daily (24h) | Cyber threats, nation-state activity, ransomware, critical infrastructure |
| **AI Risk** | Weekly (7-day) | AI incidents, enterprise AI exposure, model safety, governance |
| **Compute** | Weekly (7-day) | Compute concentration, semiconductor supply chain, export controls, infrastructure |

Each domain runs an independent collection, analysis, and briefing workflow with its own sources, topic taxonomy, and watchlists.

---

## Features

**Collection**
- RSS feed ingestion across all three domains
- Page-based scraping for sources without feeds
- AI Incident Database (AIID) snapshot integration for AI Risk lane
- Configurable reporting windows per domain

**Analysis**
- Priority-weighted topic scoring per domain
- AI-generated analyst notes: BLUF judgment, narrative bullets, forecast, mitigation
- CVE enrichment with NVD CVSS context
- Threat actor mapping and MITRE ATT&CK tactic/technique tagging
- Watchlist monitoring: China, Iran Conflict, Critical Infrastructure, Ransomware, AI Incidents, Export Controls

**Streamlit Portal**
- Overview, Top Stories, Analyst Notes, Watchlists, All Stories
- Domain switcher (CTI / AI Risk / Compute)
- Archive chat — ask questions across stored reports by date range
- Digest tab — deep topic synthesis across multiple reports
- Briefing Builder — structured memos by focus area with saved views:
  - CTI: Leadership, China Watch, Iran Conflict, Critical Infrastructure, Vulnerabilities
  - AI Risk: Executive, AI Incidents, Enterprise AI Exposure, Model Safety, Governance
  - Compute: Executive, Compute Concentration, Infrastructure Constraints, Export Controls, Semiconductors
- DOCX and Markdown export for briefings and analyst notes
- Optional password protection for shared portal deployments

---

## Architecture

```
scraper.py           ← Collection, analysis, and report generation engine
streamlit_app.py     ← Streamlit web portal
domains.py           ← Domain configuration (sources, topics, watchlists, cadence)
backfill_json_reports.py    ← Convert historical Markdown reports to JSON
backfill_aiid_snapshots.py  ← Import AIID snapshot archives
refresh_analyst_notes.py    ← Normalize or regenerate historical analyst notes
```

**Stack:** Python · Streamlit · OpenAI API · feedparser · NVD API

---

## Setup

**1. Clone the repo**
```bash
git clone https://github.com/jed-burke/cti-intelligence-platform.git
cd cti-intelligence-platform
```

**2. Install dependencies**
```bash
pip install -r requirements.txt
```

**3. Configure environment**
```bash
cp .env.example .env
```

Edit `.env` with your values:
```env
OPENAI_API_KEY=your_key_here

# Optional — email delivery
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=you@example.com
SMTP_PASSWORD=your_app_password
EMAIL_FROM=you@example.com
EMAIL_TO=you@example.com

# Optional — portal access control
PORTAL_ACCESS_PASSWORD=your_shared_password

# Optional — custom topic priority weights
TOP_STORY_PRIORITY=China:100,Critical Infrastructure:90,Ransomware:80
```

**4. Run the scraper**
```bash
# Default (CTI domain, 24h window)
python scraper.py

# Specific domain
python scraper.py --domain ai-risk
python scraper.py --domain compute

# With AI analyst notes
python scraper.py --ai

# With email delivery
python scraper.py --ai --email
```

**5. Launch the portal**
```bash
streamlit run streamlit_app.py
```

**6. Automate daily runs**

Windows — double-click or schedule:
```
run_daily_news.cmd
```

---

## Automation

The wrapper scripts run `--ai --email` with a fixed 6:00 AM ET anchor. Once `.env` is configured, scheduling via Windows Task Scheduler delivers a daily briefing automatically.

For cloud deployment, see [DEPLOYMENT.md](DEPLOYMENT.md).

---

## Related

**[AI Compute Intelligence System](https://github.com/jed-burke/ai-compute-intelligence)** — A companion project with deep RAG-based analysis of global AI compute infrastructure, a scenario modeling engine (causal impact + Bayesian confidence scoring), and an interactive company dashboard covering 12 frontier AI organizations.

---

*Built with Python · OpenAI API · Streamlit*
