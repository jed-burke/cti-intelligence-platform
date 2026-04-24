from __future__ import annotations

import html
import json
import os
import re
import urllib.error
import urllib.request
import datetime as dt
import zipfile
from io import BytesIO
from pathlib import Path

import streamlit as st

from domains import CTI_DOMAIN, DOMAIN_CONFIGS, DomainConfig, get_domain_config


DATA_DIR = CTI_DOMAIN.data_dir
SUMMARY_DIR = CTI_DOMAIN.output_dir
BRIEFINGS_DIR = CTI_DOMAIN.briefings_dir
LIBRARY_DIR = Path("Library")
OPENAI_API_URL = "https://api.openai.com/v1/responses"
DEFAULT_CHAT_MODEL = "gpt-5-mini"
DEFAULT_ENV_FILE = Path(".env")
CTI_BRIEFING_VIEW_PRESETS = {
    "Custom": {"focus": "All", "days": 7, "label": "Custom"},
    "Leadership": {"focus": "All", "days": 7, "label": "Leadership"},
    "China Watch": {"focus": "China", "days": 7, "label": "China Watch"},
    "Iran Conflict": {"focus": "Iran Conflict", "days": 7, "label": "Iran Conflict"},
    "Critical Infrastructure": {"focus": "Critical Infrastructure", "days": 7, "label": "Critical Infrastructure"},
    "Vulnerabilities": {"focus": "Vulnerability", "days": 7, "label": "Vulnerabilities"},
}

AI_RISK_BRIEFING_VIEW_PRESETS = {
    "Custom": {"focus": "All", "days": 7, "label": "Custom"},
    "Executive": {"focus": "All", "days": 7, "label": "Executive"},
    "AI Incidents": {"focus": "AI Incidents", "days": 7, "label": "AI Incidents"},
    "Enterprise AI Exposure": {"focus": "Enterprise AI Exposure", "days": 7, "label": "Enterprise AI Exposure"},
    "Model Safety": {"focus": "Model Safety", "days": 7, "label": "Model Safety"},
    "Governance": {"focus": "Governance", "days": 7, "label": "Governance"},
}

COMPUTE_BRIEFING_VIEW_PRESETS = {
    "Custom": {"focus": "All", "days": 7, "label": "Custom"},
    "Executive": {"focus": "All", "days": 7, "label": "Executive"},
    "Compute Concentration": {"focus": "Compute Concentration", "days": 7, "label": "Compute Concentration"},
    "Infrastructure Constraints": {"focus": "Infrastructure Constraints", "days": 7, "label": "Infrastructure Constraints"},
    "Export Controls": {"focus": "Export Controls", "days": 7, "label": "Export Controls"},
    "Semiconductors": {"focus": "Semiconductors", "days": 7, "label": "Semiconductors"},
}

BRIEFING_STYLE_GUIDANCE = {
    "Custom": {
        "description": "Balanced memo style using the selected focus and date range.",
        "prompt": "Write in a balanced briefing style that synthesizes judgments and keeps enough operational detail to support follow-up action.",
    },
    "Leadership": {
        "description": "High-level strategic synthesis for senior leaders, with less technical detail and more emphasis on risk, direction, and organizational burden.",
        "prompt": "Write for senior leaders. Emphasize strategic direction, business risk, operational burden, and what is changing across the reporting window. Keep jargon light and synthesize across stories rather than listing them.",
    },
    "China Watch": {
        "description": "Operational watchlist style with closer attention to campaign behavior, targeting, and defender burden.",
        "prompt": "Write in an operational watchlist style. Emphasize campaign behavior, targeting patterns, likely intent, and the implications for defenders tracking China-linked activity.",
    },
    "Iran Conflict": {
        "description": "Geopolitical watchlist style focused on escalation, targeting, and spillover risk.",
        "prompt": "Write in a geopolitical watchlist style. Emphasize escalation risk, targeting patterns, likely spillover, and the burden on organizations exposed to Iran-linked or conflict-driven cyber activity.",
    },
    "Critical Infrastructure": {
        "description": "Infrastructure-protection style focused on exposure, operational dependencies, and service-impact risk.",
        "prompt": "Write for a critical-infrastructure audience. Emphasize exposed systems, sector dependencies, service impact, and the operational steps needed to reduce risk.",
    },
    "Vulnerabilities": {
        "description": "Defender-focused style centered on exploitability, exposure, and mitigation urgency.",
        "prompt": "Write for defender teams prioritizing vulnerabilities. Emphasize exploitability, exposure, patching urgency, and how the vulnerabilities could scale across environments.",
    },
    "Executive": {
        "description": "High-level synthesis emphasizing directional change, strategic exposure, and decision relevance.",
        "prompt": "Write for senior decision-makers. Emphasize directional change, strategic consequences, and where sustained attention or investment is most warranted.",
    },
    "AI Incidents": {
        "description": "Incident-focused view emphasizing real-world failures, harm patterns, and organizational exposure.",
        "prompt": "Write in an incident-analysis style. Emphasize real-world failures, emerging harm patterns, exposure pathways, and how organizations should interpret operational significance.",
    },
    "Enterprise AI Exposure": {
        "description": "Enterprise-focused view centered on implementation gaps, identity risk, and defensive burden.",
        "prompt": "Write for enterprise security and risk leaders. Emphasize implementation gaps, identity and access exposure, governance friction, and where defenders bear the operational burden.",
    },
    "Model Safety": {
        "description": "Model-safety view focused on evaluations, red teaming, and systemic frontier-model risk.",
        "prompt": "Write in a model-safety analysis style. Emphasize evaluations, red teaming, misuse pathways, and what the reporting suggests about frontier-model risk and control effectiveness.",
    },
    "Governance": {
        "description": "Policy and framework view focused on standards, governance shifts, and implementation pressure.",
        "prompt": "Write in a governance-analysis style. Emphasize frameworks, standards, implementation pressure, and what policy movement changes for organizations adopting or overseeing AI systems.",
    },
    "Compute Concentration": {
        "description": "Strategic view focused on concentration risk, hyperscaler dependence, and competitive leverage.",
        "prompt": "Write in a strategic compute style. Emphasize concentration risk, dependency on a small number of providers, and how the reporting shifts leverage across states, firms, and operators.",
    },
    "Infrastructure Constraints": {
        "description": "Operational infrastructure view centered on power, cooling, cloud capacity, and deployment bottlenecks.",
        "prompt": "Write for readers tracking compute bottlenecks. Emphasize infrastructure constraints, power and cooling limitations, capacity friction, and how those constraints shape competitive and operational outcomes.",
    },
    "Export Controls": {
        "description": "Geoeconomic view focused on controls, restrictions, and strategic adaptation.",
        "prompt": "Write in a geoeconomic competition style. Emphasize export controls, strategic adaptation, supply-chain consequences, and how restrictions are changing the competitive environment.",
    },
    "Semiconductors": {
        "description": "Industrial and supply-chain view centered on chips, fabs, accelerators, and dependency risk.",
        "prompt": "Write in an industrial-analysis style. Emphasize semiconductor supply, accelerator dependencies, fabrication concentration, and the strategic meaning of changes in chip availability or control.",
    },
}

THREAT_ACTOR_ALIAS_MAP = {
    "volt typhoon": {"group_id": "G1017", "canonical_name": "Volt Typhoon"},
    "salt typhoon": {"group_id": "G1045", "canonical_name": "Salt Typhoon"},
    "flax typhoon": {"group_id": "G1038", "canonical_name": "Flax Typhoon"},
    "lazarus": {"group_id": "G0032", "canonical_name": "Lazarus Group"},
    "apt29": {"group_id": "G0016", "canonical_name": "APT29"},
    "cozy bear": {"group_id": "G0016", "canonical_name": "APT29"},
    "apt28": {"group_id": "G0007", "canonical_name": "APT28"},
    "fancy bear": {"group_id": "G0007", "canonical_name": "APT28"},
    "sandworm": {"group_id": "G0034", "canonical_name": "Sandworm Team"},
    "mustang panda": {"group_id": "G0129", "canonical_name": "Mustang Panda"},
    "scarlet mimic": {"group_id": "G0029", "canonical_name": "Scarlet Mimic"},
    "unc3886": {"group_id": "G1032", "canonical_name": "UNC3886"},
}


def get_domain_data_dir(domain_slug: str) -> Path:
    return get_domain_config(domain_slug).data_dir


def get_domain_summary_dir(domain_slug: str) -> Path:
    return get_domain_config(domain_slug).output_dir


def get_domain_briefings_dir(domain_slug: str) -> Path:
    return get_domain_config(domain_slug).briefings_dir


def get_domain_cadence(domain_slug: str) -> str:
    return "Weekly" if get_domain_config(domain_slug).default_window_hours >= 168 else "Daily"


def get_report_cadence(report: dict) -> str:
    return get_domain_cadence(report.get("domain", CTI_DOMAIN.slug))


def get_domain_aiid_snapshot_dir(domain_slug: str) -> Path:
    return get_domain_data_dir(domain_slug) / "aiid_snapshots"


def configure_app_domain(domain_slug: str) -> DomainConfig:
    global DATA_DIR
    global SUMMARY_DIR
    global BRIEFINGS_DIR
    domain = get_domain_config(domain_slug)
    DATA_DIR = domain.data_dir
    SUMMARY_DIR = domain.output_dir
    BRIEFINGS_DIR = domain.briefings_dir
    return domain


def get_report_files(domain_slug: str = CTI_DOMAIN.slug) -> list[Path]:
    data_dir = get_domain_data_dir(domain_slug)
    if not data_dir.exists():
        return []
    return sorted(data_dir.glob("*.json"), reverse=True)


def load_report(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def build_report_index(report_files: list[Path]) -> tuple[dict[dt.date, Path], list[dt.date]]:
    indexed: dict[dt.date, Path] = {}
    for path in report_files:
        report_date = parse_report_date(path.stem)
        if report_date and report_date not in indexed:
            indexed[report_date] = path
    available_dates = sorted(indexed.keys())
    return indexed, available_dates


def get_openai_api_key() -> str:
    return get_config_value("OPENAI_API_KEY")


def get_access_password() -> str:
    return get_config_value("PORTAL_ACCESS_PASSWORD", "APP_ACCESS_PASSWORD")


def get_config_value(*names: str) -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    try:
        for name in names:
            if name in st.secrets:
                value = str(st.secrets[name]).strip()
                if value:
                    return value
    except Exception:
        pass
    return ""


def is_authenticated() -> bool:
    if not get_access_password():
        return True
    return bool(st.session_state.get("portal_authenticated", False))


def load_env_file(env_path: Path = DEFAULT_ENV_FILE) -> None:
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip().strip("'").strip('"')
        if name and name not in os.environ:
            os.environ[name] = value


def tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]{3,}", (text or "").lower()))


def collect_archive_reports(domain_slug: str = CTI_DOMAIN.slug) -> list[dict]:
    return [load_report(path) for path in get_report_files(domain_slug)]


def get_aiid_snapshot_files(domain_slug: str) -> list[Path]:
    snapshot_dir = get_domain_aiid_snapshot_dir(domain_slug)
    if not snapshot_dir.exists():
        return []
    return sorted(snapshot_dir.glob("*.json"), reverse=True)


def collect_aiid_snapshots(domain_slug: str) -> list[dict]:
    return [load_report(path) for path in get_aiid_snapshot_files(domain_slug)]


def parse_report_date(value: str) -> dt.date | None:
    try:
        return dt.date.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def format_editorial_date(value: dt.date | str | None) -> str:
    if isinstance(value, str):
        parsed = parse_report_date(value)
        if not parsed:
            return value
        value = parsed
    if isinstance(value, dt.date):
        return value.strftime("%A, %d %B %Y")
    return ""


def get_briefing_presets(domain_slug: str) -> dict[str, dict]:
    if domain_slug == "ai-risk":
        return AI_RISK_BRIEFING_VIEW_PRESETS
    if domain_slug == "compute":
        return COMPUTE_BRIEFING_VIEW_PRESETS
    return CTI_BRIEFING_VIEW_PRESETS


def get_chat_placeholder(domain_slug: str) -> str:
    if domain_slug == "ai-risk":
        return "Example: What themes have been most consistent in enterprise AI exposure over the past two weeks?"
    if domain_slug == "compute":
        return "Example: How have compute concentration and infrastructure constraints changed across the past month?"
    return "Example: What themes have been most consistent in the China watchlist over the past two weeks?"


def get_domain_switch_suggestion(question: str, current_domain_slug: str) -> tuple[str, str] | None:
    text = (question or "").lower()
    if not text.strip():
        return None

    domain_signals = {
        "cti": [
            "china",
            "chinese",
            "iran",
            "ransomware",
            "phishing",
            "malware",
            "zero-day",
            "cve",
            "critical infrastructure",
            "threat actor",
            "mitre",
        ],
        "ai-risk": [
            "ai risk",
            "ai incident",
            "artificial intelligence",
            "llm",
            "model safety",
            "frontier model",
            "prompt injection",
            "jailbreak",
            "shadow ai",
            "agentic",
            "ai governance",
        ],
        "compute": [
            "compute",
            "gpu",
            "semiconductor",
            "chip",
            "hyperscaler",
            "data center",
            "export control",
            "cloud capacity",
            "power constraint",
        ],
    }
    labels = {slug: config.label for slug, config in DOMAIN_CONFIGS.items()}
    scores = {
        slug: sum(1 for signal in signals if signal in text)
        for slug, signals in domain_signals.items()
        if slug != current_domain_slug
    }
    if not scores:
        return None
    suggested_slug, score = max(scores.items(), key=lambda item: item[1])
    if score <= 0:
        return None
    return suggested_slug, labels.get(suggested_slug, suggested_slug)


def render_auth_gate() -> None:
    expected_password = get_access_password()
    if not expected_password:
        return

    if is_authenticated():
        return

    st.markdown(
        """
        <div style="max-width:640px;margin:4rem auto 0 auto;padding:2rem 2.25rem;border:1px solid rgba(148,163,184,0.18);
        border-radius:18px;background:linear-gradient(180deg, rgba(15,23,42,0.94), rgba(17,24,39,0.9));">
            <div style="font-size:0.82rem;letter-spacing:0.16em;text-transform:uppercase;color:#94a3b8;margin-bottom:0.8rem;">
                Secure Access
            </div>
            <div style="font-size:2rem;font-weight:700;color:#f8fafc;line-height:1.1;margin-bottom:0.8rem;">
                Cyber Security News Summary
            </div>
            <div style="color:#cbd5e1;font-size:1rem;line-height:1.6;">
                This portal is protected. Enter the shared access password to continue into the reporting, analysis, chat, and briefing workspace.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.form("portal_login_form", clear_on_submit=False):
        password_value = st.text_input("Access password", type="password")
        submitted = st.form_submit_button("Enter Portal", type="primary")
        if submitted:
            if password_value == expected_password:
                st.session_state["portal_authenticated"] = True
                st.rerun()
            else:
                st.error("That password did not match the portal access password.")


def build_chat_documents(reports: list[dict]) -> list[dict]:
    documents: list[dict] = []
    for report in reports:
        report_date = report.get("date", "")
        report_date_obj = parse_report_date(report_date)
        top_story_lookup = {story.get("link", ""): story for story in report.get("top_stories", [])}

        for story in report.get("top_stories", []):
            content = " ".join(
                [
                    story.get("title", ""),
                    story.get("summary", ""),
                    " ".join(story.get("topics", [])),
                    " ".join(story.get("cves", [])),
                    " ".join(
                        f"{cve} {details.get('score', '')} {details.get('severity', '')}"
                        for cve, details in story.get("cve_details", {}).items()
                    ),
                    " ".join(actor.get("name", "") for actor in story.get("threat_actors", [])),
                    " ".join(story.get("attack_techniques", [])),
                    story.get("source", ""),
                ]
            ).strip()
            documents.append(
                {
                    "kind": "top_story",
                    "date": report_date,
                    "date_obj": report_date_obj,
                    "title": story.get("title", ""),
                    "source": story.get("source", ""),
                    "link": story.get("link", ""),
                    "content": content,
                    "tokens": tokenize(content),
                }
            )

        for story in report.get("stories", []):
            content = " ".join(
                [
                    story.get("title", ""),
                    story.get("summary", ""),
                    story.get("full_summary", ""),
                    " ".join(story.get("topics", [])),
                    " ".join(story.get("cves", [])),
                    " ".join(
                        f"{cve} {details.get('score', '')} {details.get('severity', '')}"
                        for cve, details in story.get("cve_details", {}).items()
                    ),
                    " ".join(actor.get("name", "") for actor in story.get("threat_actors", [])),
                    " ".join(story.get("attack_techniques", [])),
                    story.get("source", ""),
                ]
            ).strip()
            documents.append(
                {
                    "kind": "story",
                    "date": report_date,
                    "date_obj": report_date_obj,
                    "title": story.get("title", ""),
                    "source": story.get("source", ""),
                    "link": story.get("link", ""),
                    "content": content,
                    "tokens": tokenize(content),
                }
            )

        analyst_notes = report.get("analyst_notes", {})
        for link, note in analyst_notes.get("top_stories", {}).items():
            linked_story = top_story_lookup.get(link, {})
            content = " ".join(
                [
                    note.get("title", ""),
                    note.get("bluf", ""),
                    note.get("opening_paragraph", ""),
                    " ".join(note.get("analysis_paragraphs", [])),
                    note.get("outlook", ""),
                    " ".join(note.get("supporting_outlook_insights", [])),
                    " ".join(note.get("wildcards", [])),
                    note.get("mitigation_box", ""),
                    " ".join(linked_story.get("cves", [])),
                    " ".join(
                        f"{cve} {details.get('score', '')} {details.get('severity', '')}"
                        for cve, details in linked_story.get("cve_details", {}).items()
                    ),
                    " ".join(actor.get("name", "") for actor in linked_story.get("threat_actors", [])),
                    " ".join(linked_story.get("attack_techniques", [])),
                ]
            ).strip()
            documents.append(
                {
                    "kind": "analyst_note",
                    "date": report_date,
                    "date_obj": report_date_obj,
                    "title": note.get("title", ""),
                    "source": "Analyst Note",
                    "link": link,
                    "content": content,
                    "tokens": tokenize(content),
                }
            )

        for watchlist_name, note in analyst_notes.get("watchlists", {}).items():
            linked_watchlist = report.get("watchlists", {}).get(watchlist_name, [])
            content = " ".join(
                [
                    note.get("title", watchlist_name),
                    note.get("bluf", ""),
                    note.get("opening_paragraph", ""),
                    " ".join(note.get("analysis_paragraphs", [])),
                    note.get("outlook", ""),
                    " ".join(note.get("supporting_outlook_insights", [])),
                    " ".join(note.get("wildcards", [])),
                    note.get("mitigation_box", ""),
                    " ".join(
                        cve
                        for story in linked_watchlist
                        for cve in story.get("cves", [])
                    ),
                    " ".join(
                        f"{cve} {details.get('score', '')} {details.get('severity', '')}"
                        for story in linked_watchlist
                        for cve, details in story.get("cve_details", {}).items()
                    ),
                    " ".join(
                        actor.get("name", "")
                        for story in linked_watchlist
                        for actor in story.get("threat_actors", [])
                    ),
                    " ".join(
                        technique
                        for story in linked_watchlist
                        for technique in story.get("attack_techniques", [])
                    ),
                ]
            ).strip()
            documents.append(
                {
                    "kind": "watchlist_note",
                    "date": report_date,
                    "date_obj": report_date_obj,
                    "title": note.get("title", watchlist_name),
                    "source": f"Watchlist: {watchlist_name}",
                    "link": "",
                    "content": content,
                    "tokens": tokenize(content),
                }
            )

    return documents


def build_aiid_chat_documents(snapshots: list[dict]) -> list[dict]:
    documents: list[dict] = []
    for snapshot in snapshots:
        snapshot_date = snapshot.get("snapshot_date", "")
        snapshot_date_obj = parse_report_date(snapshot_date)
        for story in snapshot.get("stories", [])[:20]:
            content = " ".join(
                [
                    story.get("title", ""),
                    story.get("summary", ""),
                    story.get("full_summary", ""),
                    " ".join(story.get("topics", [])),
                    " ".join(story.get("cves", [])),
                    " ".join(
                        f"{cve} {details.get('score', '')} {details.get('severity', '')}"
                        for cve, details in story.get("cve_details", {}).items()
                    ),
                    " ".join(actor.get("name", "") for actor in story.get("threat_actors", [])),
                    " ".join(story.get("attack_techniques", [])),
                    story.get("source", ""),
                ]
            ).strip()
            documents.append(
                {
                    "kind": "incident_snapshot",
                    "date": snapshot_date,
                    "date_obj": snapshot_date_obj,
                    "title": story.get("title", ""),
                    "source": "AI Incident Database Snapshot",
                    "link": story.get("link", ""),
                    "content": content,
                    "tokens": tokenize(content),
                }
            )
    return documents


def rank_chat_documents(question: str, documents: list[dict], limit: int = 8) -> list[dict]:
    query_tokens = tokenize(question)
    if not query_tokens:
        return []

    scored: list[tuple[tuple[int, int, int], dict]] = []
    for document in documents:
        overlap = len(query_tokens.intersection(document["tokens"]))
        if overlap == 0:
            continue
        title_overlap = len(query_tokens.intersection(tokenize(document.get("title", ""))))
        source_overlap = len(query_tokens.intersection(tokenize(document.get("source", ""))))
        recency_bonus = int((document.get("date") or "0000-00-00").replace("-", ""))
        kind_bonus_map = {
            "watchlist_note": 4,
            "analyst_note": 3,
            "incident_snapshot": 3,
            "top_story": 2,
            "story": 1,
        }
        kind_bonus = kind_bonus_map.get(document.get("kind", ""), 0)
        scored.append(((overlap, title_overlap, source_overlap + kind_bonus, recency_bonus), document))

    scored.sort(key=lambda row: row[0], reverse=True)
    return [document for _, document in scored[:limit]]


def build_chat_context(documents: list[dict]) -> str:
    context_blocks: list[str] = []
    for index, document in enumerate(documents, start=1):
        citation = f"[{document.get('date', '')} | {document.get('title', '')}]"
        context_blocks.append(
            "\n".join(
                [
                    f"[Document {index}]",
                    f"Citation: {citation}",
                    f"Date: {document.get('date', '')}",
                    f"Type: {document.get('kind', '')}",
                    f"Title: {document.get('title', '')}",
                    f"Source: {document.get('source', '')}",
                    f"Link: {document.get('link', '')}",
                    f"Content: {document.get('content', '')}",
                ]
            )
        )
    return "\n\n".join(context_blocks)


def filter_documents_by_scope(
    documents: list[dict],
    scope: str,
    reference_date: dt.date | None,
    custom_start: dt.date | None,
    custom_end: dt.date | None,
) -> list[dict]:
    today = reference_date or dt.date.today()
    if scope == "Current report":
        cutoff = today - dt.timedelta(days=1)
        return [doc for doc in documents if doc.get("date_obj") and doc["date_obj"] >= cutoff]
    if scope == "Last 7 days":
        cutoff = today - dt.timedelta(days=7)
        return [doc for doc in documents if doc.get("date_obj") and doc["date_obj"] >= cutoff]
    if scope == "Last 30 days":
        cutoff = today - dt.timedelta(days=30)
        return [doc for doc in documents if doc.get("date_obj") and doc["date_obj"] >= cutoff]
    if scope == "Custom range" and custom_start and custom_end:
        return [
            doc for doc in documents
            if doc.get("date_obj") and custom_start <= doc["date_obj"] <= custom_end
        ]
    return documents


def filter_reports_by_range(reports: list[dict], start_date: dt.date, end_date: dt.date) -> list[dict]:
    filtered: list[dict] = []
    for report in reports:
        report_date = parse_report_date(report.get("date", ""))
        if report_date and start_date <= report_date <= end_date:
            filtered.append(report)
    return filtered


def get_focus_options(reports: list[dict]) -> list[str]:
    options = {"All"}
    for report in reports:
        options.update(report.get("watchlists", {}).keys())
        for story in report.get("stories", []):
            options.update(story.get("topics", []))
    return sorted(options)


def report_matches_focus(report: dict, focus: str) -> bool:
    if focus == "All":
        return True
    if focus in report.get("watchlists", {}):
        return True
    for story in report.get("stories", []):
        if focus in story.get("topics", []):
            return True
    return False


def collect_briefing_sources(report: dict, focus: str) -> dict:
    top_stories: list[dict] = []
    top_story_notes: list[dict] = []
    watchlist_notes: list[dict] = []

    top_story_lookup = {story.get("link", ""): story for story in report.get("top_stories", [])}
    for link, note in report.get("analyst_notes", {}).get("top_stories", {}).items():
        story = top_story_lookup.get(link, {})
        if focus != "All" and focus not in story.get("topics", []) and focus not in note.get("title", ""):
            if focus not in report.get("watchlists", {}):
                continue
        top_story_notes.append({"note": note, "story": story})
        if story:
            top_stories.append(story)

    if focus in report.get("analyst_notes", {}).get("watchlists", {}):
        watchlist_notes.append(
            {
                "name": focus,
                "note": report["analyst_notes"]["watchlists"][focus],
                "stories": report.get("watchlists", {}).get(focus, []),
            }
        )
    elif focus == "All":
        for watchlist_name, note in report.get("analyst_notes", {}).get("watchlists", {}).items():
            watchlist_notes.append(
                {
                    "name": watchlist_name,
                    "note": note,
                    "stories": report.get("watchlists", {}).get(watchlist_name, []),
                }
            )

    deduped_top_stories: list[dict] = []
    seen_links: set[str] = set()
    for story in top_stories:
        link = story.get("link", "")
        if link and link not in seen_links:
            seen_links.add(link)
            deduped_top_stories.append(story)

    return {
        "top_stories": deduped_top_stories[:6],
        "top_story_notes": top_story_notes[:6],
        "watchlist_notes": watchlist_notes[:3],
    }


def get_report_artifact_paths(report_date: str) -> dict[str, Path]:
    return {
        "summary": SUMMARY_DIR / f"{report_date}.md",
        "json": DATA_DIR / f"{report_date}.json",
    }


def first_sentence(text: str) -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    match = re.match(r"(.+?[.!?])(\s+.*)?$", cleaned, flags=re.DOTALL)
    return match.group(1).strip() if match else cleaned


def build_briefing_digest_seed(reports: list[dict], focus: str, start_date: dt.date, end_date: dt.date) -> str:
    return generate_digest_fallback(
        reports,
        focus,
        start_date,
        end_date,
        {"top_stories", "top_story_notes", "watchlist_notes"},
    )


def build_briefing_context(reports: list[dict], focus: str, start_date: dt.date, end_date: dt.date) -> str:
    blocks: list[str] = []
    digest_seed = build_briefing_digest_seed(reports, focus, start_date, end_date)
    if digest_seed.strip():
        blocks.append(f"Digest seed:\n{digest_seed}")
    for report in reports:
        if not report_matches_focus(report, focus):
            continue
        sources = collect_briefing_sources(report, focus)
        top_story_lines = [
            f"- {story.get('title', '')} | {story.get('source', '')} | {story.get('summary', '')}"
            for story in sources["top_stories"]
        ]
        top_story_note_lines = [
            f"- {entry['note'].get('title', '')} | BLUF: {entry['note'].get('bluf', '')} | Key line 1: {first_sentence(entry['note'].get('analysis_paragraphs', [''])[0] if entry['note'].get('analysis_paragraphs') else '')} | Key line 2: {first_sentence(entry['note'].get('analysis_paragraphs', ['', ''])[1] if len(entry['note'].get('analysis_paragraphs', [])) > 1 else '')} | Key line 3: {first_sentence(entry['note'].get('outlook', ''))} | Mitigation: {entry['note'].get('mitigation_box', '')}"
            for entry in sources["top_story_notes"]
        ]
        watchlist_note_lines = [
            f"- {entry['name']} | BLUF: {entry['note'].get('bluf', '')} | Key line 1: {first_sentence(entry['note'].get('analysis_paragraphs', [''])[0] if entry['note'].get('analysis_paragraphs') else '')} | Key line 2: {first_sentence(entry['note'].get('analysis_paragraphs', ['', ''])[1] if len(entry['note'].get('analysis_paragraphs', [])) > 1 else '')} | Key line 3: {first_sentence(entry['note'].get('analysis_paragraphs', ['', '', ''])[2] if len(entry['note'].get('analysis_paragraphs', [])) > 2 else '')} | Outlook: {entry['note'].get('outlook', '')} | Mitigation: {entry['note'].get('mitigation_box', '')}"
            for entry in sources["watchlist_notes"]
        ]
        blocks.append(
            "\n".join(
                [
                    f"Date: {report.get('date', '')}",
                    f"Summary mode: {report.get('summary_mode', '')}",
                    "Watchlist notes:",
                    "\n".join(watchlist_note_lines) if watchlist_note_lines else "- No watchlist notes in scope",
                    "Top story analyst notes:",
                    "\n".join(top_story_note_lines) if top_story_note_lines else "- No top story analyst notes in scope",
                    "Top stories:",
                    "\n".join(top_story_lines) if top_story_lines else "- No focused top stories",
                ]
            )
        )
    return "\n\n".join(blocks)


def collect_digest_sources(report: dict, focus: str, include_types: set[str]) -> dict[str, list[dict]]:
    collected = {
        "stories": [],
        "top_stories": [],
        "top_story_notes": [],
        "watchlist_notes": [],
    }
    focus_lower = focus.lower()
    top_story_lookup = {story.get("link", ""): story for story in report.get("top_stories", [])}

    def story_matches(story: dict) -> bool:
        if focus == "All":
            return True
        haystack = " ".join(
            [
                story.get("title", ""),
                story.get("summary", ""),
                story.get("full_summary", ""),
                story.get("source", ""),
                " ".join(story.get("topics", [])),
            ]
        ).lower()
        return focus_lower in haystack or focus in story.get("topics", [])

    if "stories" in include_types:
        for story in report.get("stories", []):
            if story_matches(story):
                collected["stories"].append(story)

    if "top_stories" in include_types:
        for story in report.get("top_stories", []):
            if story_matches(story):
                collected["top_stories"].append(story)

    if "top_story_notes" in include_types:
        for link, note in report.get("analyst_notes", {}).get("top_stories", {}).items():
            story = top_story_lookup.get(link, {})
            note_text = " ".join(
                [
                    note.get("title", ""),
                    note.get("bluf", ""),
                    note.get("opening_paragraph", ""),
                    " ".join(note.get("analysis_paragraphs", [])),
                    note.get("outlook", ""),
                ]
            ).lower()
            if focus == "All" or focus_lower in note_text or story_matches(story):
                collected["top_story_notes"].append({"note": note, "story": story, "link": link})

    if "watchlist_notes" in include_types:
        for watchlist_name, note in report.get("analyst_notes", {}).get("watchlists", {}).items():
            note_text = " ".join(
                [
                    watchlist_name,
                    note.get("title", ""),
                    note.get("bluf", ""),
                    note.get("opening_paragraph", ""),
                    " ".join(note.get("analysis_paragraphs", [])),
                    note.get("outlook", ""),
                ]
            ).lower()
            if focus == "All" or focus_lower in note_text or focus == watchlist_name:
                collected["watchlist_notes"].append(
                    {
                        "name": watchlist_name,
                        "note": note,
                        "stories": report.get("watchlists", {}).get(watchlist_name, []),
                    }
                )

    return collected


def collect_aiid_digest_sources(snapshots: list[dict], focus: str) -> list[dict]:
    if not snapshots:
        return []
    focus_lower = focus.lower()
    collected: list[dict] = []
    for snapshot in snapshots:
        for story in snapshot.get("stories", []):
            if focus == "All":
                collected.append({"snapshot": snapshot, "story": story})
                continue
            haystack = " ".join(
                [
                    story.get("title", ""),
                    story.get("summary", ""),
                    story.get("full_summary", ""),
                    story.get("source", ""),
                    " ".join(story.get("topics", [])),
                ]
            ).lower()
            if focus_lower in haystack or focus in story.get("topics", []):
                collected.append({"snapshot": snapshot, "story": story})
    return collected


def collect_digest_enrichment(reports: list[dict], focus: str, include_types: set[str], aiid_snapshots: list[dict] | None = None) -> dict:
    threat_actor_map: dict[str, dict] = {}
    cves: list[str] = []
    cve_details: dict[str, dict] = {}
    techniques: list[str] = []

    def merge_story_enrichment(story: dict) -> None:
        for actor in story.get("threat_actors", []):
            name = actor.get("name", "").strip()
            if name and name not in threat_actor_map:
                threat_actor_map[name] = actor
        for cve in story.get("cves", []):
            if cve and cve not in cves:
                cves.append(cve)
            if cve and cve in story.get("cve_details", {}):
                cve_details[cve] = story["cve_details"][cve]
        for technique in story.get("attack_techniques", []):
            if technique and technique not in techniques:
                techniques.append(technique)

    for report in reports:
        collected = collect_digest_sources(report, focus, include_types)
        for story in collected["stories"]:
            merge_story_enrichment(story)
        for story in collected["top_stories"]:
            merge_story_enrichment(story)
        for entry in collected["top_story_notes"]:
            merge_story_enrichment(entry.get("story", {}))
        for entry in collected["watchlist_notes"]:
            for story in entry.get("stories", []):
                merge_story_enrichment(story)

    if aiid_snapshots and "incident_snapshots" in include_types:
        for entry in collect_aiid_digest_sources(aiid_snapshots, focus):
            merge_story_enrichment(entry.get("story", {}))

    return {
        "threat_actors": list(threat_actor_map.values()),
        "cves": cves,
        "cve_details": cve_details,
        "attack_techniques": techniques,
    }


def build_digest_context(reports: list[dict], focus: str, include_types: set[str], aiid_snapshots: list[dict] | None = None) -> str:
    blocks: list[str] = []
    for report in reports:
        collected = collect_digest_sources(report, focus, include_types)
        if not any(collected.values()):
            continue

        lines = [f"Date: {report.get('date', '')}", f"Summary mode: {report.get('summary_mode', '')}"]
        if collected["watchlist_notes"]:
            lines.append("Watchlist analyst notes:")
            lines.extend(
                f"- {entry['name']} | BLUF: {entry['note'].get('bluf', '')} | Outlook: {entry['note'].get('outlook', '')}"
                for entry in collected["watchlist_notes"]
            )
        if collected["top_story_notes"]:
            lines.append("Top story analyst notes:")
            lines.extend(
                f"- {entry['note'].get('title', '')} | BLUF: {entry['note'].get('bluf', '')} | Outlook: {entry['note'].get('outlook', '')}"
                for entry in collected["top_story_notes"]
            )
        if collected["top_stories"]:
            lines.append("Top stories:")
            lines.extend(
                f"- {story.get('title', '')} | {story.get('source', '')} | {story.get('summary', '')}"
                for story in collected["top_stories"]
            )
        if collected["stories"]:
            lines.append("Stories:")
            lines.extend(
                f"- {story.get('title', '')} | {story.get('source', '')} | {story.get('summary', '') or story.get('full_summary', '')}"
                for story in collected["stories"][:8]
            )
        blocks.append("\n".join(lines))

    if aiid_snapshots and "incident_snapshots" in include_types:
        incident_entries = collect_aiid_digest_sources(aiid_snapshots, focus)
        if incident_entries:
            snapshot_lines = ["AI Incident Database snapshots:"]
            for entry in incident_entries[:12]:
                snapshot = entry["snapshot"]
                story = entry["story"]
                snapshot_lines.append(
                    f"- {snapshot.get('snapshot_date', '')} | {story.get('title', '')} | {story.get('summary', '') or story.get('full_summary', '')}"
                )
            blocks.append("\n".join(snapshot_lines))
    return "\n\n".join(blocks)


def collect_digest_enrichment(reports: list[dict], focus: str, include_types: set[str], aiid_snapshots: list[dict] | None = None) -> dict:
    stories: list[dict] = []
    seen_links: set[str] = set()

    for report in reports:
        collected = collect_digest_sources(report, focus, include_types)
        for story in collected["stories"] + collected["top_stories"]:
            link = story.get("link", "")
            key = link or story.get("title", "")
            if key and key not in seen_links:
                seen_links.add(key)
                stories.append(story)
        for entry in collected["top_story_notes"]:
            story = entry.get("story", {})
            link = story.get("link", "")
            key = link or story.get("title", "")
            if story and key and key not in seen_links:
                seen_links.add(key)
                stories.append(story)
        for entry in collected["watchlist_notes"]:
            for story in entry.get("stories", []):
                link = story.get("link", "")
                key = link or story.get("title", "")
                if key and key not in seen_links:
                    seen_links.add(key)
                    stories.append(story)

    if aiid_snapshots and "incident_snapshots" in include_types:
        for entry in collect_aiid_digest_sources(aiid_snapshots, focus):
            story = entry.get("story", {})
            link = story.get("link", "")
            key = link or story.get("title", "")
            if story and key and key not in seen_links:
                seen_links.add(key)
                stories.append(story)

    enrichment = aggregate_story_enrichment(stories)
    cve_details: dict[str, dict] = {}
    for story in stories:
        for cve, details in story.get("cve_details", {}).items():
            if cve not in cve_details:
                cve_details[cve] = details
    enrichment["cve_details"] = cve_details
    return enrichment


def generate_digest_fallback(
    reports: list[dict],
    focus: str,
    start_date: dt.date,
    end_date: dt.date,
    include_types: set[str],
    aiid_snapshots: list[dict] | None = None,
) -> str:
    executive_lines: list[str] = []
    targeting_lines: list[str] = []
    tradecraft_lines: list[str] = []
    reports_used = 0
    for report in reports:
        collected = collect_digest_sources(report, focus, include_types)
        if not any(collected.values()):
            continue
        reports_used += 1
        for entry in collected["watchlist_notes"][:2]:
            executive_line = " ".join(
                part for part in [
                    first_sentence(entry["note"].get("bluf", "")),
                    first_sentence(entry["note"].get("opening_paragraph", "")),
                ] if part
            ).strip()
            if executive_line and executive_line not in executive_lines:
                executive_lines.append(executive_line)

            targeting_line = " ".join(
                part for part in [
                    first_sentence(entry["note"].get("analysis_paragraphs", [""])[0] if entry["note"].get("analysis_paragraphs") else ""),
                    first_sentence(entry["note"].get("outlook", "")),
                ] if part
            ).strip()
            if targeting_line and targeting_line not in targeting_lines:
                targeting_lines.append(targeting_line)
        for entry in collected["top_story_notes"][:3]:
            targeting_line = " ".join(
                part for part in [
                    first_sentence(entry["note"].get("bluf", "")),
                    first_sentence(entry["note"].get("analysis_paragraphs", [""])[0] if entry["note"].get("analysis_paragraphs") else ""),
                ] if part
            ).strip()
            if targeting_line and targeting_line not in targeting_lines:
                targeting_lines.append(targeting_line)

            tradecraft_line = " ".join(
                part for part in [
                    first_sentence(entry["note"].get("analysis_paragraphs", ["", ""])[1] if len(entry["note"].get("analysis_paragraphs", [])) > 1 else ""),
                    first_sentence(entry["note"].get("outlook", "")),
                ] if part
            ).strip()
            if tradecraft_line and tradecraft_line not in tradecraft_lines:
                tradecraft_lines.append(tradecraft_line)
        for story in (collected["top_stories"] + collected["stories"])[:3]:
            tradecraft_line = " ".join(
                part for part in [story.get("title", ""), first_sentence(story.get("summary", "") or story.get("full_summary", ""))] if part
            ).strip()
            if tradecraft_line and tradecraft_line not in tradecraft_lines:
                tradecraft_lines.append(tradecraft_line)

    if aiid_snapshots and "incident_snapshots" in include_types:
        for entry in collect_aiid_digest_sources(aiid_snapshots, focus)[:6]:
            story = entry["story"]
            overview_line = first_sentence(story.get("summary", "") or story.get("full_summary", ""))
            if overview_line and overview_line not in executive_lines:
                executive_lines.append(overview_line)
            tradecraft_line = " ".join(
                part for part in [story.get("title", ""), first_sentence(story.get("summary", "") or story.get("full_summary", ""))] if part
            ).strip()
            if tradecraft_line and tradecraft_line not in tradecraft_lines:
                tradecraft_lines.append(tradecraft_line)

    bluf = (
        f"The {focus.lower() if focus != 'All' else 'selected'} digest from {start_date.isoformat()} to {end_date.isoformat()} "
        f"draws on {reports_used} report(s) and highlights the strongest reporting and analytic continuity across the archive."
    )
    overview_paragraph = executive_lines[0] if executive_lines else "The selected reporting shows the strongest continuity in analyst judgments, affected sectors, and operational burden across the archive window."
    targeting_intro = "Targeting patterns in the selected reporting suggest the most important changes are showing up in who is being prioritized and what those choices imply about adversary intent. These shifts matter because they change where defenders should expect pressure to concentrate first."
    targeting_bullets = "\n".join(f"- {line}" for line in targeting_lines[:4]) or "- No clear targeting shifts were isolated from the selected range."
    tradecraft_intro = "Tradecraft changes in the selected reporting point to evolving access paths, operating models, and technical dependencies rather than isolated one-off activity. That matters because even modest shifts in access or tooling can alter defender timelines and cost burdens quickly."
    tradecraft_bullets = "\n".join(f"- {line}" for line in tradecraft_lines[:4]) or "- No distinct tradecraft changes were isolated from the selected range."
    implications_intro = (
        "The implications are becoming clearer at both the operational and strategic levels. Near term, the pressure falls on defender workflows, exposure management, and coordination. Over longer horizons, the issue affects how advantage accumulates between attackers and defenders."
    )
    implications_bullets = (
        "- Operationally, defenders should expect recurring pressure on validation, monitoring, patch execution, and prioritization around the most consequential changes.\n"
        "- Strategically, the issue should be tracked as a continuity problem across the archive rather than a single-report event.\n"
        "- The main risk is that repeated patterns harden into a more scalable adversary advantage before organizations adapt their collection and mitigation posture."
    )
    outlook_intro = (
        "The outlook depends on whether the current reporting signal sustains, broadens, or begins to fragment across affected sectors and operators. The most useful mitigation choices are the ones that stay tightly linked to the targeting and tradecraft patterns already visible in the digest."
    )
    outlook_text = (
        "The trend is most likely to continue unless the underlying reporting signal fragments or the affected targets change materially. "
        "Use this digest to judge whether the pattern is accelerating, stabilizing, or broadening into a more systemic issue."
    )
    mitigation_bullets = (
        "- Prioritize the highest-consequence affected systems, sectors, or watchlists surfaced in the digest.\n"
        "- Use the linked analyst notes to validate where targeting or tradecraft is actually changing.\n"
        "- Align follow-up collection, defensive action, and leadership attention to the issues that persist across multiple report dates.\n"
        "- Re-run the digest over rolling windows to see whether the trend is sustaining, fragmenting, or broadening."
    )
    return (
        f"Executive Overview. {bluf}\n\n"
        f"{overview_paragraph}\n\n"
        f"Shifts in Targeting and Intent. {targeting_intro}\n\n"
        f"{targeting_bullets}\n\n"
        f"Evolving Tradecraft and Access Vectors. {tradecraft_intro}\n\n"
        f"{tradecraft_bullets}\n\n"
        f"Operational and Strategic Implications. {implications_intro}\n\n"
        f"{implications_bullets}\n\n"
        f"Outlook and Mitigation Priorities. {outlook_intro} {outlook_text}\n\n"
        f"{mitigation_bullets}"
    )


def generate_digest_memo(
    reports: list[dict],
    focus: str,
    start_date: dt.date,
    end_date: dt.date,
    include_types: set[str],
    model: str,
    aiid_snapshots: list[dict] | None = None,
) -> str:
    api_key = get_openai_api_key()
    if not api_key:
        return generate_digest_fallback(reports, focus, start_date, end_date, include_types, aiid_snapshots)

    context = build_digest_context(reports, focus, include_types, aiid_snapshots)
    if not context.strip():
        return generate_digest_fallback(reports, focus, start_date, end_date, include_types, aiid_snapshots)

    prompt = (
        "You are producing a topic-focused cyber digest from archived reporting and analyst notes. "
        "Use only the provided context. "
        "Synthesize across dates and highlight what is recurring, what is new, and what matters most. "
        "Write in this structure exactly, using inline slugs rather than standalone headings: "
        "'Executive Overview. ', 'Shifts in Targeting and Intent. ', 'Evolving Tradecraft and Access Vectors. ', "
        "'Operational and Strategic Implications. ', and 'Outlook and Mitigation Priorities. '. "
        "Do not use 'BLUF:' anywhere in the digest. "
        "In Executive Overview, begin immediately after the inline slug with one sharp thesis explaining what is changing, why it matters, and whether the trend is accelerating, stabilizing, or fragmenting. Keep Executive Overview to a single paragraph only. Do not add internal sub-slugs or secondary labels inside that section. "
        "For Shifts in Targeting and Intent, begin with a 2-3 sentence overview paragraph that tees up what is changing in targeting and why it matters. Then provide 3-4 markdown bullets, each 2-3 sentences long, focused on who is being targeted, what is different from the prior period, and what the pattern suggests about intent. "
        "For Evolving Tradecraft and Access Vectors, begin with a 2-3 sentence overview paragraph that tees up what is changing in access, operator behavior, or tooling and why it matters. Then provide 3-4 markdown bullets, each 2-3 sentences long, focused on meaningful tradecraft change rather than generic cataloging. "
        "For Operational and Strategic Implications, begin with a 2-3 sentence overview paragraph that explains why the shift matters for decision-makers. Then provide 3-4 markdown bullets that cover both operational and strategic implications. "
        "For Outlook and Mitigation Priorities, begin with a 2-3 sentence overview paragraph that explains the main factors likely to shape the issue going forward and where there are opportunities to mitigate. Then provide 4-6 prioritized markdown bullets tied directly to the earlier sections. Ensure those bullets are parallel in structure and provide the basis for the claims. "
        "Prioritize analyst-note language and judgments when they are available. "
        "Write the bullets in a corporate narrative style similar to an analytic note or leadership brief. Do not begin bullets with mini declarative slugs, sector labels, or emphasis phrases like 'Law firms and professional services.' or 'Telecommunications providers.' "
        "Do not use labels like 'Basis:', 'Rationale:', or 'Why this matters:' inside bullets. Keep supporting logic in smooth narrative prose. "
        "Avoid semicolons. Do not add a separate sources section. Do not frame the outlook using repetitive wording like 'over the next 6 to 12 months.' Vary the phrasing naturally. "
        f"Focus area: {focus}\n"
        f"Date range: {start_date.isoformat()} to {end_date.isoformat()}\n"
        f"Included content: {', '.join(sorted(include_types))}\n\n"
        f"Context:\n{context}"
    )

    payload = {"model": model, "input": prompt}
    request = urllib.request.Request(
        OPENAI_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            response_json = json.loads(response.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return generate_digest_fallback(reports, focus, start_date, end_date, include_types, aiid_snapshots)

    output_text = str(response_json.get("output_text", "")).strip()
    if output_text:
        return output_text

    chunks: list[str] = []
    for output_item in response_json.get("output", []):
        if isinstance(output_item, dict):
            for content_item in output_item.get("content", []):
                if isinstance(content_item, dict) and isinstance(content_item.get("text"), str):
                    chunks.append(content_item["text"].strip())
    answer = "\n".join(chunk for chunk in chunks if chunk)
    return answer or generate_digest_fallback(reports, focus, start_date, end_date, include_types, aiid_snapshots)


def generate_briefing_fallback(reports: list[dict], focus: str, start_date: dt.date, end_date: dt.date, preset_name: str) -> str:
    dates = f"{start_date.isoformat()} to {end_date.isoformat()}"
    note_blufs: list[str] = []
    threat_points: list[str] = []
    mitigation_points: list[str] = []
    digest_seed = build_briefing_digest_seed(reports, focus, start_date, end_date)
    for report in reports:
        sources = collect_briefing_sources(report, focus)
        for watchlist_entry in sources["watchlist_notes"]:
            bluf = watchlist_entry["note"].get("bluf", "")
            if bluf and bluf not in note_blufs:
                note_blufs.append(bluf)
            threat_line = " ".join(
                part
                for part in [
                    first_sentence(watchlist_entry["note"].get("bluf", "")),
                    first_sentence(watchlist_entry["note"].get("analysis_paragraphs", [""])[0] if watchlist_entry["note"].get("analysis_paragraphs") else ""),
                ]
                if part
            ).strip()
            if threat_line and threat_line not in threat_points:
                threat_points.append(threat_line)
            mitigation_line = " ".join(
                part
                for part in [
                    first_sentence(watchlist_entry["note"].get("analysis_paragraphs", ["", "", ""])[2] if len(watchlist_entry["note"].get("analysis_paragraphs", [])) > 2 else ""),
                    first_sentence(watchlist_entry["note"].get("mitigation_box", "")),
                ]
                if part
            ).strip()
            if mitigation_line and mitigation_line not in mitigation_points:
                mitigation_points.append(mitigation_line)
        for note_entry in sources["top_story_notes"]:
            bluf = note_entry["note"].get("bluf", "")
            if bluf and bluf not in note_blufs:
                note_blufs.append(bluf)
            note = note_entry["note"]
            threat_line = " ".join(
                part for part in [
                    first_sentence(note.get("bluf", "")),
                    first_sentence(note.get("analysis_paragraphs", [""])[0] if note.get("analysis_paragraphs") else ""),
                ] if part
            ).strip()
            if threat_line and threat_line not in threat_points:
                threat_points.append(threat_line)
            mitigation_line = " ".join(
                part for part in [
                    first_sentence(note.get("analysis_paragraphs", ["", "", ""])[2] if len(note.get("analysis_paragraphs", [])) > 2 else ""),
                    first_sentence(note.get("mitigation_box", "")),
                    first_sentence(note.get("outlook", "")),
                ] if part
            ).strip()
            if mitigation_line and mitigation_line not in mitigation_points:
                mitigation_points.append(mitigation_line)
    discussion_lines = threat_points[:3] + mitigation_points[:2]
    if not discussion_lines and digest_seed:
        discussion_lines = [first_sentence(paragraph) for paragraph in digest_seed.split("\n\n") if first_sentence(paragraph)]
    highlight_text = "\n".join(f"- {item}" for item in discussion_lines[:5]) or "- No standout themes were isolated from the selected range."
    bluf_text = note_blufs[0] if note_blufs else first_sentence(digest_seed) or (
        f"The {focus.lower() if focus != 'All' else 'selected'} reporting from {dates} shows a persistent operational burden on defenders and recurring pressure on patching, monitoring, and coordination."
    )
    implication_text = {
        "Leadership": f"The reporting from {dates} suggests leadership attention should stay on organizational exposure, patching tempo, and the operational burden on teams managing recurring high-consequence events.",
        "China Watch": f"The reporting from {dates} suggests China-linked activity should be tracked as a persistent operational problem with continued implications for monitoring, exposure validation, and campaign tracking.",
        "Iran Conflict": f"The reporting from {dates} suggests the current threat picture should be viewed through an escalation lens, with attention to spillover risk, targeting shifts, and politically driven cyber activity.",
        "Critical Infrastructure": f"The reporting from {dates} suggests infrastructure operators should keep prioritizing exposed systems, service continuity, and the operational dependencies that make disruption harder to absorb.",
        "Vulnerabilities": f"The reporting from {dates} suggests defender teams should maintain urgency around exploitability, exposure reduction, and patch execution for the most consequential flaws.",
        "Executive": f"The reporting from {dates} suggests sustained leadership attention should stay on directional change, dependency risk, and where the burden of adaptation is shifting across organizations and operators.",
        "AI Incidents": f"The reporting from {dates} suggests AI incidents should be treated as an accumulating operational signal rather than isolated failures, with implications for governance, deployment decisions, and harm reduction.",
        "Enterprise AI Exposure": f"The reporting from {dates} suggests enterprise adoption is creating recurring security and governance friction, especially where identity, access, and implementation discipline lag deployment speed.",
        "Model Safety": f"The reporting from {dates} suggests model-safety questions should be tracked as a live operational and strategic issue, especially where evaluations, red teaming, and misuse controls are not keeping pace with deployment.",
        "Governance": f"The reporting from {dates} suggests governance and framework developments are becoming more consequential for implementation choices, oversight posture, and how organizations justify AI adoption at scale.",
        "Compute Concentration": f"The reporting from {dates} suggests compute concentration should be tracked as a strategic dependency problem with implications for market leverage, resilience, and long-term competitive position.",
        "Infrastructure Constraints": f"The reporting from {dates} suggests infrastructure limits are becoming more operationally important, especially where power, cooling, and capacity bottlenecks affect deployment speed or concentration risk.",
        "Export Controls": f"The reporting from {dates} suggests export controls should be read as a dynamic competition variable, with implications for supply-chain adaptation, substitution, and strategic positioning.",
        "Semiconductors": f"The reporting from {dates} suggests semiconductor developments should be tracked as a core input to compute competition, resilience, and dependency risk rather than as a narrow technology-sector issue.",
    }.get(
        preset_name,
        f"The reporting from {dates} points to recurring operational pressure on defenders and a need to align patching, monitoring, and leadership coordination around the highest-consequence issues.",
    )
    mitigation_text = mitigation_points[0] if mitigation_points else "Prioritize exposure validation, fast patch and mitigation decisions, and tighter coordination across security operations, vulnerability management, and leadership stakeholders."
    return (
        f"**BLUF:** {bluf_text}\n\n"
        f"**Discussion Points:**\n{highlight_text}\n\n"
        f"**Implications:** {implication_text}\n\n"
        f"**Mitigation:** {mitigation_text}"
    )


def generate_briefing_memo(reports: list[dict], focus: str, start_date: dt.date, end_date: dt.date, model: str, preset_name: str) -> str:
    api_key = get_openai_api_key()
    if not api_key:
        return generate_briefing_fallback(reports, focus, start_date, end_date, preset_name)

    context = build_briefing_context(reports, focus, start_date, end_date)
    style_guidance = BRIEFING_STYLE_GUIDANCE.get(preset_name, BRIEFING_STYLE_GUIDANCE["Custom"])
    prompt = (
        "You are producing a concise cyber briefing memo from archived analyst notes and top stories. "
        "Use only the provided context. "
        "Prioritize the language and judgments in the archived analyst notes, watchlist notes, and digest seed over the shorter top-story summaries. "
        "The memo should sound like a polished leadership product, not a headline digest. "
        f"{style_guidance['prompt']} "
        "Write in this structure exactly: "
        "BLUF:, Discussion Points:, Implications:, Mitigation:. "
        "Under Discussion Points, provide 3-5 markdown bullets and make each bullet 2-3 sentences long. "
        "Lean especially on the BLUFs, the first sentences of the analyst-note paragraphs, the watchlist-note judgments, and the digest-style synthesis when framing those bullets. "
        "Balance the memo at roughly 60 percent threat characterization and 40 percent mitigation and defensive response. "
        "That means the discussion points and implications should still lead with the threat, but every section should keep the mitigation burden visible rather than treating it as an afterthought. "
        "Each discussion bullet should begin with a clear judgment sentence, then add one or two sentences explaining why the point matters or what is changing. "
        "Keep the memo executive-ready, concise, and analytical. "
        "Avoid semicolons. "
        "Do not add a separate sources section. "
        f"Focus area: {focus}\n"
        f"Date range: {start_date.isoformat()} to {end_date.isoformat()}\n\n"
        f"Context:\n{context}"
    )

    payload = {"model": model, "input": prompt}
    request = urllib.request.Request(
        OPENAI_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            response_json = json.loads(response.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return generate_briefing_fallback(reports, focus, start_date, end_date, preset_name)

    output_text = str(response_json.get("output_text", "")).strip()
    if output_text:
        return output_text

    chunks: list[str] = []
    for output_item in response_json.get("output", []):
        if isinstance(output_item, dict):
            for content_item in output_item.get("content", []):
                if isinstance(content_item, dict) and isinstance(content_item.get("text"), str):
                    chunks.append(content_item["text"].strip())
    answer = "\n".join(chunk for chunk in chunks if chunk)
    return answer or generate_briefing_fallback(reports, focus, start_date, end_date, preset_name)


def ask_archive_question(question: str, context_documents: list[dict], model: str) -> str:
    api_key = get_openai_api_key()
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY is not set.")

    prompt = (
        "You are answering questions about a cyber security news archive and analyst-note collection. "
        "Use only the provided context. If the context is insufficient, say so clearly. "
        "Use this house style whenever the question is analytical or comparative. "
        "Start with a heading-like line 'BLUF:' followed by one polished analytic paragraph of 2-4 sentences. "
        "That paragraph should read like a short executive judgment, not a raw summary, and should borrow the language and conclusions of the analyst notes and digest-like synthesis whenever the context supports it. "
        "Then add a heading-like line 'Discussion Points:' followed by 3-5 markdown bullets. Every discussion point must begin with a '-' markdown bullet. Do not place plain sentences directly under that heading. "
        "Each discussion bullet should be 2-3 sentences long, written in a clean corporate narrative style, and explain what is changing, why it matters, or what is placing new burden on defenders. "
        "If especially useful, end with a heading-like line 'Implications:' followed by one short analytic paragraph of 2-3 sentences. "
        "Do not produce ranked lists like 'Top 10 trends' unless the user explicitly asks for a ranked list. Prefer 3-5 concise bullets instead. "
        "Use short paragraphs and real markdown bullets so the response is easy to scan. "
        "Avoid semicolons. Prefer short declarative sentences instead. "
        "Cite substantive claims inline using the provided citation labels, for example [2026-04-10 | Example Title]. "
        "Use citations throughout the answer, not just at the end. "
        "If multiple context items support the same point, cite the strongest one or two most relevant items. "
        "Do not add a separate 'Sources' section unless the user explicitly asks for one. Keep sourcing subtle and integrated into the prose. "
        "Do not invent facts beyond the supplied archive context.\n\n"
        f"Question: {question}\n\n"
        f"Context:\n{build_chat_context(context_documents)}"
    )

    payload = {"model": model, "input": prompt}
    request = urllib.request.Request(
        OPENAI_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            response_json = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        error_body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"OpenAI chat request failed with HTTP {exc.code}: {error_body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"OpenAI chat request failed: {exc.reason}") from exc

    output_text = str(response_json.get("output_text", "")).strip()
    if output_text:
        return output_text

    chunks: list[str] = []
    for output_item in response_json.get("output", []):
        if isinstance(output_item, dict):
            for content_item in output_item.get("content", []):
                if isinstance(content_item, dict) and isinstance(content_item.get("text"), str):
                    chunks.append(content_item["text"].strip())
    answer = "\n".join(chunk for chunk in chunks if chunk)
    if not answer:
        raise RuntimeError("OpenAI returned an empty chat response.")
    return answer


def render_first_sentence_bold(text: str) -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    match = re.match(r"(.+?[.!?])(\s+.*)?$", cleaned, flags=re.DOTALL)
    if not match:
        return f"<strong>{html.escape(cleaned)}</strong>"
    first = html.escape(match.group(1).strip())
    rest = html.escape((match.group(2) or "").strip())
    if rest:
        return f"<strong>{first}</strong> {rest}"
    return f"<strong>{first}</strong>"


def render_first_sentence_bold_html(text: str) -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    match = re.match(r"(.+?[.!?](?:<sup[^>]*>\[\d+\]</sup>)*)((?:\s|&nbsp;).*)?$", cleaned, flags=re.DOTALL)
    if not match:
        return f"<strong>{cleaned}</strong>"
    first = match.group(1).strip()
    rest = (match.group(2) or "").strip()
    if rest:
        return f"<strong>{first}</strong> {rest}"
    return f"<strong>{first}</strong>"


def render_chat_answer(answer: str) -> str:
    cleaned_answer = re.sub(r"\s*;\s*", ". ", (answer or "").strip())
    cleaned_answer = re.sub(r"\.\s*\.", ".", cleaned_answer)
    cleaned_answer = re.sub(r"\s+", " ", cleaned_answer)
    cleaned_answer = re.sub(r"\s+(\d+\.)\s+", r"\n- \1 ", cleaned_answer)
    cleaned_answer = cleaned_answer.replace("Top 10 trends (based on severity and exposure)", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Supporting points -", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Supporting points:", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Discussion points -", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Discussion points:", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Discussion Points -", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Discussion Points:", "\n\nDiscussion Points\n")
    cleaned_answer = cleaned_answer.replace("Implications:", "\n\nImplications\n")
    cleaned_answer = cleaned_answer.replace("Conclusion:", "BLUF\n")
    cleaned_answer = cleaned_answer.replace("BLUF:", "BLUF\n")
    cleaned_answer = re.sub(r"\s+-\s+", "\n- ", cleaned_answer)
    escaped = html.escape(cleaned_answer)
    pattern = re.compile(r"\[(\d{4}-\d{2}-\d{2})(?: \| ([^\]]+))?\]")
    footnotes: list[tuple[str, str]] = []
    footnote_index: dict[tuple[str, str], int] = {}

    def replace_citation(match: re.Match) -> str:
        date_part = match.group(1)
        title_part = match.group(2) or "Archive source"
        key = (date_part, title_part)
        if key not in footnote_index:
            footnote_index[key] = len(footnotes) + 1
            footnotes.append(key)
        number = footnote_index[key]
        return (
            "<sup style='color:#6b7280;font-size:0.72em; font-weight:600; white-space:nowrap;'>"
            f"[{number}]"
            "</sup>"
        )

    rendered = pattern.sub(replace_citation, escaped)
    rendered = re.sub(
        r"((?:<sup[^>]*>\[\d+\]</sup>)+)([.,])",
        r"\2\1",
        rendered,
    )
    rendered = rendered.replace("\n\n", "<br>")
    rendered = rendered.replace("\n", "<br>")

    lines = rendered.split("<br>")
    formatted_lines: list[str] = []
    previous_heading = ""
    in_discussion_list = False
    current_section = ""

    for line in lines:
        stripped = line.strip()
        lowered = re.sub(r"<[^>]+>", "", stripped).strip().lower()

        if lowered in {"bluf", "discussion points", "implications"}:
            if in_discussion_list:
                formatted_lines.append("</ul>")
                in_discussion_list = False
            title_map = {
                "bluf": "BLUF:",
                "discussion points": "Discussion Points:",
                "implications": "Implications:",
            }
            formatted_lines.append(f"<div style='margin:0.28rem 0 0.12rem 0;'><strong>{title_map[lowered]}</strong></div>")
            previous_heading = lowered
            current_section = lowered
            continue

        if previous_heading == "discussion points" and stripped and not stripped.startswith("-"):
            plain_text = html.unescape(re.sub(r"<[^>]+>", "", stripped))
            formatted_lines.append(render_first_sentence_bold(plain_text))
            previous_heading = ""
            continue

        if stripped.startswith("- "):
            if not in_discussion_list:
                formatted_lines.append("<ul style='margin:0.12rem 0 0.35rem 1.2rem; padding-left:0.85rem;'>")
                in_discussion_list = True
            bullet_text = stripped[2:].strip()
            formatted_lines.append(f"<li style='margin-bottom:0.18rem;'>{bullet_text}</li>")
        else:
            if in_discussion_list:
                formatted_lines.append("</ul>")
                in_discussion_list = False
            if current_section in {"bluf", "implications"} and stripped:
                formatted_lines.append(f"<div style='margin:0 0 0.2rem 0;'>{render_first_sentence_bold_html(stripped)}</div>")
            else:
                formatted_lines.append(f"<div style='margin:0 0 0.2rem 0;'>{line}</div>")
        if stripped:
            previous_heading = ""

    if in_discussion_list:
        formatted_lines.append("</ul>")

    rendered = "".join(formatted_lines)
    rendered = rendered.replace("</ul><div", "</ul><div")
    rendered = re.sub(r"(?:<div style='margin:0 0 0\.2rem 0;'></div>)+", "", rendered)
    rendered = re.sub(r"</div>\s*<div style='margin:0\.28rem 0 0\.12rem 0;'>", "</div><div style='margin:0.22rem 0 0.12rem 0;'>", rendered)
    rendered = re.sub(r"</ul>\s*<div style='margin:0\.28rem 0 0\.12rem 0;'>", "</ul><div style='margin:0.18rem 0 0.12rem 0;'>", rendered)
    if footnotes:
        footnote_items = "".join(
            f"<li><span style='color:#6b7280;'>[{index}]</span> {html.escape(date_part)} | {html.escape(title_part)}</li>"
            for index, (date_part, title_part) in enumerate(footnotes, start=1)
        )
        rendered += (
            "<div style='margin-top:0.45rem;padding-top:0.35rem;border-top:1px solid #e5e7eb;"
            "color:#4b5563;font-size:0.92em;'>"
            "<div style='font-weight:600;margin-bottom:0.18rem;'>References</div>"
            f"<ol style='margin:0;padding-left:1.1rem;'>{footnote_items}</ol>"
            "</div>"
        )
    return rendered


def render_briefing_output(text: str) -> str:
    cleaned = re.sub(r"\s*;\s*", ". ", (text or "").strip())
    cleaned = re.sub(r"\.\s*\.", ".", cleaned)
    cleaned = cleaned.replace("BLUF:", "BLUF\n")
    cleaned = cleaned.replace("Executive Overview:", "Executive Overview\n")
    cleaned = cleaned.replace("Shifts in Targeting and Intent:", "\n\nShifts in Targeting and Intent\n")
    cleaned = cleaned.replace("Evolving Tradecraft and Access Vectors:", "\n\nEvolving Tradecraft and Access Vectors\n")
    cleaned = cleaned.replace("Operational and Strategic Implications:", "\n\nOperational and Strategic Implications\n")
    cleaned = cleaned.replace("Outlook and Mitigation Priorities:", "\n\nOutlook and Mitigation Priorities\n")
    cleaned = cleaned.replace("Discussion Points:", "\n\nDiscussion Points\n")
    cleaned = cleaned.replace("Implications:", "\n\nImplications\n")
    cleaned = cleaned.replace("Mitigation:", "\n\nMitigation\n")
    cleaned = re.sub(r"\s+-\s+", "\n- ", cleaned)
    escaped = html.escape(cleaned)
    escaped = escaped.replace("\n\n", "<br>").replace("\n", "<br>")

    lines = escaped.split("<br>")
    formatted_lines: list[str] = []
    in_list = False
    for line in lines:
        stripped = line.strip()
        lowered = re.sub(r"<[^>]+>", "", stripped).strip().lower()
        if lowered in {
            "bluf",
            "executive overview",
            "shifts in targeting and intent",
            "evolving tradecraft and access vectors",
            "operational and strategic implications",
            "outlook and mitigation priorities",
            "discussion points",
            "implications",
            "mitigation",
        }:
            if in_list:
                formatted_lines.append("</ul>")
                in_list = False
            formatted_lines.append(f"<strong>{lowered.title()}:</strong>")
            continue
        if stripped.startswith("- "):
            if not in_list:
                formatted_lines.append("<ul style='margin:0.2rem 0 0.45rem 1.35rem; padding-left:0.9rem;'>")
                in_list = True
            formatted_lines.append(f"<li style='margin-bottom:0.2rem;'>{stripped[2:].strip()}</li>")
            continue
        if in_list:
            formatted_lines.append("</ul>")
            in_list = False
        formatted_lines.append(line)
        if in_list:
            formatted_lines.append("</ul>")
    compact_lines: list[str] = []
    previous_blank = False
    for line in formatted_lines:
        is_blank = line == ""
        if is_blank and previous_blank:
            continue
        if compact_lines and compact_lines[-1] == "" and line.startswith("<strong>"):
            compact_lines.pop()
        compact_lines.append(line)
        previous_blank = is_blank
    rendered = "<br>".join(compact_lines)
    rendered = rendered.replace("</ul><br><strong>", "</ul><strong>")
    rendered = rendered.replace("<br><ul", "<ul")
    rendered = rendered.replace("<strong>Discussion Points:</strong>", "<br><strong>Discussion Points:</strong>")
    rendered = rendered.replace("<strong>Discussion Points:</strong><br><ul", "<br><strong>Discussion Points:</strong><ul")
    return rendered


def normalize_digest_text(text: str) -> str:
    cleaned = re.sub(r"\s*;\s*", ". ", (text or "").strip())
    cleaned = re.sub(r"\.\s*\.", ".", cleaned)
    cleaned = cleaned.replace("BLUF:", "")
    cleaned = re.sub(r"\s+Basis:\s+", " ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+Rationale:\s+", " ", cleaned, flags=re.IGNORECASE)
    for slug in [
        "Shifts in Targeting and Intent.",
        "Evolving Tradecraft and Access Vectors.",
        "Operational and Strategic Implications.",
        "Outlook and Mitigation Priorities.",
    ]:
        cleaned = re.sub(rf"\s*{re.escape(slug)}\s*", f"\n\n{slug} ", cleaned)
    cleaned = re.sub(
        r"\n\s*(Why this moment matters now|Who is most affected|What kind of problem this is becoming)\.\s+",
        " ",
        cleaned,
    )
    cleaned = re.sub(
        r"(?m)^-\s*[A-Z][A-Za-z0-9/&,\- ]{1,60}\.\s+",
        "- ",
        cleaned,
    )
    return cleaned.strip()


def render_digest_output(text: str) -> str:
    cleaned = normalize_digest_text(text)
    cleaned = re.sub(r"\n\s*-\s+", "\n- ", cleaned)
    paragraphs = [part.strip() for part in re.split(r"\n\s*\n", cleaned) if part.strip()]
    slugs = [
        "Executive Overview.",
        "Shifts in Targeting and Intent.",
        "Evolving Tradecraft and Access Vectors.",
        "Operational and Strategic Implications.",
        "Outlook and Mitigation Priorities.",
    ]
    rendered_parts: list[str] = []

    for paragraph in paragraphs:
        lines = [line.strip() for line in paragraph.splitlines() if line.strip()]
        bullet_start = next((index for index, line in enumerate(lines) if line.startswith("- ")), None)
        if bullet_start is not None:
            text_lines = lines[:bullet_start]
            bullet_lines = [line[2:].strip() for line in lines[bullet_start:] if line.startswith("- ")]

            if text_lines:
                paragraph_text = " ".join(text_lines)
                rendered_parts.append(_render_digest_paragraph(paragraph_text, slugs))

            if bullet_lines:
                bullet_html = "".join(f"<li style='margin-bottom:0.6rem;'>{html.escape(item)}</li>" for item in bullet_lines)
                rendered_parts.append(
                    "<div style='margin:0.1rem 0 0.65rem 2.25rem; max-width:92%;'>"
                    f"<ul style='margin:0; padding-left:1.1rem;'>{bullet_html}</ul>"
                    "</div>"
                )
            continue

        rendered_parts.append(_render_digest_paragraph(paragraph, slugs))

    return "".join(rendered_parts)


def _render_digest_paragraph(paragraph: str, slugs: list[str]) -> str:
    escaped_paragraph = html.escape(paragraph)
    for slug in slugs:
        if paragraph.startswith(slug):
            escaped_slug = html.escape(slug)
            remainder = html.escape(paragraph[len(slug):].strip())
            if remainder:
                return f"<p style='margin:0 0 0.5rem 0; line-height:1.58;'><strong>{escaped_slug}</strong> {remainder}</p>"
            return f"<p style='margin:0 0 0.5rem 0; line-height:1.58;'><strong>{escaped_slug}</strong></p>"

    return f"<p style='margin:0 0 0.5rem 0; line-height:1.58;'>{escaped_paragraph}</p>"


def build_briefing_markdown(text: str) -> str:
    cleaned = (text or "").strip()
    cleaned = cleaned.replace("BLUF:", "## BLUF\n")
    cleaned = cleaned.replace("Executive Overview:", "## Executive Overview\n")
    cleaned = cleaned.replace("Shifts in Targeting and Intent:", "\n\n## Shifts in Targeting and Intent\n")
    cleaned = cleaned.replace("Evolving Tradecraft and Access Vectors:", "\n\n## Evolving Tradecraft and Access Vectors\n")
    cleaned = cleaned.replace("Operational and Strategic Implications:", "\n\n## Operational and Strategic Implications\n")
    cleaned = cleaned.replace("Outlook and Mitigation Priorities:", "\n\n## Outlook and Mitigation Priorities\n")
    cleaned = cleaned.replace("Discussion Points:", "\n\n## Discussion Points\n")
    cleaned = cleaned.replace("Implications:", "\n\n## Implications\n")
    cleaned = cleaned.replace("Mitigation:", "\n\n## Mitigation\n")
    return cleaned.strip() + "\n"


def build_digest_markdown(text: str) -> str:
    cleaned = normalize_digest_text(text)
    slugs = [
        "Executive Overview.",
        "Shifts in Targeting and Intent.",
        "Evolving Tradecraft and Access Vectors.",
        "Operational and Strategic Implications.",
        "Outlook and Mitigation Priorities.",
    ]
    paragraphs = [part.strip() for part in re.split(r"\n\s*\n", cleaned) if part.strip()]
    output_lines: list[str] = []

    for paragraph in paragraphs:
        if paragraph.startswith("- "):
            output_lines.append(paragraph)
            output_lines.append("")
            continue
        matched_slug = next((slug for slug in slugs if paragraph.startswith(slug)), None)
        if matched_slug:
            output_lines.append(f"## {matched_slug[:-1]}")
            remainder = paragraph[len(matched_slug):].strip()
            if remainder:
                output_lines.append(remainder)
            output_lines.append("")
        else:
            output_lines.append(paragraph)
            output_lines.append("")

    return "\n".join(output_lines).strip() + "\n"


def build_digest_technical_references_markdown(enrichment: dict) -> str:
    lines: list[str] = []
    threat_actors = enrichment.get("threat_actors", [])
    cves = enrichment.get("cves", [])
    cve_details = enrichment.get("cve_details", {})
    techniques = enrichment.get("attack_techniques", [])

    if not threat_actors and not cves and not techniques:
        return ""

    lines.extend(["## Technical References", ""])
    if threat_actors:
        actor_links = []
        for actor in threat_actors[:8]:
            actor_url = get_actor_mitre_url(actor)
            if actor_url:
                actor_links.append(f"[{actor['name']}]({actor_url})")
            else:
                actor_links.append(actor["name"])
        lines.append(f"- Threat actors: {', '.join(actor_links)}")
    if cves:
        cve_links = []
        for cve in cves[:10]:
            details = cve_details.get(cve, {})
            if details.get("score") is not None:
                cve_links.append(f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve}) ({details['score']} {details.get('severity', '').title()})")
            else:
                cve_links.append(f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve})")
        lines.append(f"- CVEs: {', '.join(cve_links)}")
    if techniques:
        technique_links = []
        for technique in techniques[:10]:
            technique_id = technique.split(" ", 1)[0]
            technique_links.append(f"[{technique}](https://attack.mitre.org/techniques/{technique_id}/)")
        lines.append(f"- ATT&CK techniques: {', '.join(technique_links)}")
    lines.append("")
    return "\n".join(lines)


def render_digest_technical_references(enrichment: dict) -> None:
    threat_actors = enrichment.get("threat_actors", [])
    cves = enrichment.get("cves", [])
    techniques = enrichment.get("attack_techniques", [])
    if not threat_actors and not cves and not techniques:
        return

    render_deskline("Technical References")
    st.subheader("Technical References")
    if threat_actors:
        actor_links = []
        for actor in threat_actors[:8]:
            actor_url = get_actor_mitre_url(actor)
            if actor_url:
                actor_links.append(
                    f"<a href='{html.escape(actor_url, quote=True)}' target='_blank'>{html.escape(actor['name'])}</a>"
                )
            else:
                actor_links.append(html.escape(actor["name"]))
        st.markdown(f"<strong>Threat actors:</strong> {', '.join(actor_links)}", unsafe_allow_html=True)
    if cves:
        cve_details = enrichment.get("cve_details", {})
        cve_links = []
        for cve in cves[:10]:
            details = cve_details.get(cve, {})
            if details.get("score") is not None:
                cve_links.append(f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve}) ({details['score']} {details.get('severity', '').title()})")
            else:
                cve_links.append(f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve})")
        st.markdown(f"**CVEs:** {', '.join(cve_links)}")
    if techniques:
        technique_links = []
        for technique in techniques[:10]:
            technique_id = technique.split(" ", 1)[0]
            technique_links.append(f"[{technique}](https://attack.mitre.org/techniques/{technique_id}/)")
        st.markdown(f"**ATT&CK techniques:** {', '.join(technique_links)}")


def build_briefing_docx_bytes(title: str, markdown_text: str) -> bytes:
    document_lines = [line.strip() for line in markdown_text.splitlines()]

    def paragraph_xml(
        text: str,
        bold: bool = False,
        size: int | None = None,
        color: str | None = None,
        spacing_before: int = 0,
        spacing_after: int = 160,
        indent_left: int = 0,
        hanging: int = 0,
        bullet: bool = False,
    ) -> str:
        escaped = (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        run_props: list[str] = []
        if bold:
            run_props.append("<w:b/>")
        if size is not None:
            run_props.append(f"<w:sz w:val=\"{size}\"/>")
        if color:
            run_props.append(f"<w:color w:val=\"{color}\"/>")
        run_props_xml = f"<w:rPr>{''.join(run_props)}</w:rPr>" if run_props else ""
        numbering_xml = "<w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr>" if bullet else ""
        para_props = (
            f"<w:pPr><w:spacing w:before=\"{spacing_before}\" w:after=\"{spacing_after}\"/>"
            f"{numbering_xml}"
            f"{f'<w:ind w:left=\"{indent_left}\" w:hanging=\"{hanging}\"/>' if (indent_left or hanging) and not bullet else ''}</w:pPr>"
        )
        return f"<w:p>{para_props}<w:r>{run_props_xml}<w:t xml:space=\"preserve\">{escaped}</w:t></w:r></w:p>"

    body_xml = [
        paragraph_xml(title, bold=True, size=32, color="0F4C81", spacing_after=40),
        paragraph_xml("Generated by Briefing Builder", size=18, color="6B7280", spacing_after=80),
    ]
    for line in document_lines:
        if not line:
            continue
        elif line.startswith("## "):
            body_xml.append(paragraph_xml(line[3:], bold=True, size=24, color="111827", spacing_before=20, spacing_after=80))
        elif line.startswith("- "):
            body_xml.append(paragraph_xml(line[2:], size=20, spacing_after=120, bullet=True))
        else:
            body_xml.append(paragraph_xml(line, size=20, spacing_after=160))

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body_xml)}"
        "<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/>"
        "<w:pgMar w:top=\"1440\" w:right=\"1440\" w:bottom=\"1440\" w:left=\"1440\"/></w:sectPr>"
        "</w:body></w:document>"
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>'
    )
    rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        '</Relationships>'
    )
    document_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" '
        'Target="numbering.xml"/>'
        '</Relationships>'
    )
    numbering_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:abstractNum w:abstractNumId="0">'
        '<w:multiLevelType w:val="singleLevel"/>'
        '<w:lvl w:ilvl="0">'
        '<w:start w:val="1"/>'
        '<w:numFmt w:val="bullet"/>'
        '<w:lvlText w:val=""/>'
        '<w:lvlJc w:val="left"/>'
        '<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr>'
        '<w:rPr><w:rFonts w:ascii="Symbol" w:hAnsi="Symbol"/></w:rPr>'
        '</w:lvl>'
        '</w:abstractNum>'
        '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>'
        '</w:numbering>'
    )
    content_types_xml = content_types_xml.replace(
        '</Types>',
        '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>',
    )

    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types_xml)
        archive.writestr("_rels/.rels", rels_xml)
        archive.writestr("word/document.xml", document_xml)
        archive.writestr("word/_rels/document.xml.rels", document_rels_xml)
        archive.writestr("word/numbering.xml", numbering_xml)
    return buffer.getvalue()


def save_briefing_files(title: str, markdown_text: str, docx_bytes: bytes, preset_name: str, focus: str, start_date: dt.date, end_date: dt.date) -> dict[str, Path]:
    BRIEFINGS_DIR.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9]+", "-", f"{preset_name}-{focus}-{start_date.isoformat()}-{end_date.isoformat()}").strip("-").lower()
    md_path = BRIEFINGS_DIR / f"{slug}.md"
    docx_path = BRIEFINGS_DIR / f"{slug}.docx"
    md_path.write_text(markdown_text, encoding="utf-8")
    docx_path.write_bytes(docx_bytes)
    return {"markdown": md_path, "docx": docx_path}


def build_analyst_note_markdown(
    title: str,
    note: dict,
    report_date: str,
    source_name: str = "",
    story_url: str = "",
    enrichment: dict | None = None,
) -> str:
    lines = [f"# {title}", "", f"Report date: {report_date}"]
    if source_name:
        lines.append(f"Source: {source_name}")
    if story_url:
        lines.append(f"Story URL: {story_url}")

    def add_section(heading: str, body: str) -> None:
        cleaned = (body or "").strip()
        if not cleaned:
            return
        lines.extend(["", f"## {heading}", cleaned])

    add_section("BLUF", note.get("bluf", ""))
    add_section("Opening", note.get("opening_paragraph", ""))

    analysis_paragraphs = [item.strip() for item in note.get("analysis_paragraphs", []) if item.strip()]
    if analysis_paragraphs:
        lines.extend(["", "## Discussion Points"])
        lines.extend(f"- {item}" for item in analysis_paragraphs)

    if note.get("mechanism_paragraph"):
        add_section("Mechanism", note["mechanism_paragraph"])
    if note.get("implications_paragraph"):
        add_section("Implications", note["implications_paragraph"])

    core_analysis = note.get("core_analysis", [])
    if core_analysis:
        if "## Discussion Points" not in lines:
            lines.extend(["", "## Discussion Points"])
        lines.extend(f"- {block.get('text', '').strip()}" for block in core_analysis if block.get("text", "").strip())

    add_section("Outlook", note.get("outlook", ""))

    supporting = [item.strip() for item in note.get("supporting_outlook_insights", []) if item.strip()]
    if supporting:
        lines.extend(["", "## Supporting Insights"])
        lines.extend(f"- {item}" for item in supporting)

    wildcards = [item.strip() for item in note.get("wildcards", []) if item.strip()]
    if wildcards:
        lines.extend(["", "## Wildcards"])
        lines.extend(f"- {item}" for item in wildcards)

    add_section("Mitigation", note.get("mitigation_box", ""))

    if enrichment:
        actor_names = [actor.get("name", "").strip() for actor in enrichment.get("threat_actors", []) if actor.get("name", "").strip()]
        cve_details = enrichment.get("cve_details", {})
        cves = []
        for cve in enrichment.get("cves", []):
            details = cve_details.get(cve, {})
            if details.get("score") is not None:
                cves.append(f"{cve} ({details['score']} {details.get('severity', '').strip()})".strip())
            else:
                cves.append(cve)
        techniques = [technique.strip() for technique in enrichment.get("attack_techniques", []) if technique.strip()]

        if actor_names or cves or techniques:
            lines.extend(["", "## Technical References"])
            if actor_names:
                lines.append(f"- Threat actors: {', '.join(actor_names)}")
            if cves:
                lines.append(f"- CVEs: {', '.join(cves)}")
            if techniques:
                lines.append(f"- ATT&CK techniques: {', '.join(techniques)}")

    return "\n".join(lines).strip() + "\n"


def save_analyst_note_files(
    title: str,
    markdown_text: str,
    docx_bytes: bytes,
    report_date: str,
    note_kind: str,
) -> dict[str, Path]:
    BRIEFINGS_DIR.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9]+", "-", f"{note_kind}-{report_date}-{title}").strip("-").lower()
    md_path = BRIEFINGS_DIR / f"{slug}.md"
    docx_path = BRIEFINGS_DIR / f"{slug}.docx"
    md_path.write_text(markdown_text, encoding="utf-8")
    docx_path.write_bytes(docx_bytes)
    return {"markdown": md_path, "docx": docx_path}


def render_offset_bullets(title: str, items: list[str]) -> None:
    if not items:
        return
    bullet_items = "".join(f"<li>{html.escape(item)}</li>" for item in items)
    st.markdown(
        (
            f"<div style='margin: 1rem 0 0.5rem 2.5rem; padding: 0.25rem 0 0.25rem 1rem; border-left: 3px solid #d0d7de; max-width: 92%;'>"
            f"<div style='font-weight: 600; margin-bottom: 0.35rem;'>{title}</div>"
            f"<ul style='margin: 0; padding-left: 1.15rem;'>{bullet_items}</ul>"
            "</div>"
        ),
        unsafe_allow_html=True,
    )


def get_actor_mitre_url(actor: dict) -> str:
    mitre_url = str(actor.get("mitre_url", "") or "").strip()
    if mitre_url:
        return mitre_url
    group_id = str(actor.get("group_id", "") or "").strip()
    if group_id:
        return f"https://attack.mitre.org/groups/{group_id}/"
    actor_name = str(actor.get("name", "") or "").strip().lower()
    alias_match = THREAT_ACTOR_ALIAS_MAP.get(actor_name)
    if alias_match and alias_match.get("group_id"):
        return f"https://attack.mitre.org/groups/{alias_match['group_id']}/"
    return ""


def render_offset_paragraph_bullets(items: list[str]) -> None:
    cleaned_items = [item for item in items if item]
    if not cleaned_items:
        return
    bullet_items = "".join(f"<li style='margin-bottom: 0.9rem;'>{html.escape(item)}</li>" for item in cleaned_items)
    st.markdown(
        (
            "<div style='margin: 0.75rem 0 1rem 2.5rem; max-width: 92%;'>"
            f"<ul style='margin: 0; padding-left: 1.2rem;'>{bullet_items}</ul>"
            "</div>"
        ),
        unsafe_allow_html=True,
    )


def render_wildcard_bullets(items: list[str]) -> None:
    cleaned_items = [item for item in items if item]
    if not cleaned_items:
        return

    rendered_items: list[str] = []
    for item in cleaned_items:
        match = re.match(r"^\s*([A-Za-z]+)\.\s+(.*)$", item.strip(), flags=re.DOTALL)
        if match:
            slug = html.escape(match.group(1))
            rest = html.escape(match.group(2))
            rendered_items.append(f"<li style='margin-bottom: 0.9rem;'><strong>{slug}.</strong> {rest}</li>")
        else:
            rendered_items.append(f"<li style='margin-bottom: 0.9rem;'>{html.escape(item)}</li>")

    st.markdown(
        (
            "<div style='margin: 0.25rem 0 1rem 2.5rem; max-width: 92%;'>"
            f"<ul style='margin: 0; padding-left: 1.2rem;'>{''.join(rendered_items)}</ul>"
            "</div>"
        ),
        unsafe_allow_html=True,
    )


def render_story_card(story: dict) -> None:
    topics = ", ".join(story.get("topics", []))
    with st.container(border=True):
        st.markdown(f"**[{story['title']}]({story['link']})**")
        st.caption(f"{story['source']} | {story['published']}")
        if topics:
            st.caption(f"Topics: {topics}")
        st.write(story["summary"])


def render_featured_analyst_note(
    note_title: str,
    note: dict,
    story: dict,
    report_date: str,
    widget_key_prefix: str,
) -> None:
    with st.container(border=True):
        if story.get("link"):
            st.markdown(f"**[{note_title}]({story['link']})**")
        else:
            st.markdown(f"**{note_title}**")
        meta_parts = [part for part in [story.get("source", ""), story.get("published", "")] if part]
        if meta_parts:
            st.caption(" | ".join(meta_parts))
        bluf_text = note.get("bluf", "").strip() or story.get("summary", "")
        if bluf_text:
            st.markdown(render_first_sentence_bold(bluf_text), unsafe_allow_html=True)

        markdown_note = build_analyst_note_markdown(
            title=note_title,
            note=note,
            report_date=report_date,
            source_name=story.get("source", "Top Story Note"),
            story_url=story.get("link", ""),
            enrichment=story,
        )
        docx_note = build_briefing_docx_bytes(note_title, markdown_note)
        saved_note_paths = save_analyst_note_files(
            title=note_title,
            markdown_text=markdown_note,
            docx_bytes=docx_note,
            report_date=report_date,
            note_kind="top-story-note",
        )
        download_col1, download_col2 = st.columns(2)
        with download_col1:
            st.download_button(
                "Note Markdown",
                data=markdown_note,
                file_name=saved_note_paths["markdown"].name,
                mime="text/markdown",
                key=f"{widget_key_prefix}_md",
            )
        with download_col2:
            st.download_button(
                "Note DOCX",
                data=docx_note,
                file_name=saved_note_paths["docx"].name,
                mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                key=f"{widget_key_prefix}_docx",
            )

        show_full_note = st.toggle("Show full note", key=f"{widget_key_prefix}_toggle")
        if show_full_note:
            render_analyst_note(note, enrichment=story)


def render_featured_watchlist_note(
    watchlist_name: str,
    note: dict,
    stories: list[dict],
    report_date: str,
    widget_key_prefix: str,
) -> None:
    enrichment = aggregate_story_enrichment(stories)
    with st.container(border=True):
        st.markdown(f"**{watchlist_name}**")
        if stories:
            st.caption(f"{len(stories)} linked stories | {report_date}")
        else:
            st.caption(report_date)

        bluf_text = note.get("bluf", "").strip() or note.get("opening_paragraph", "")
        if bluf_text:
            st.markdown(render_first_sentence_bold(bluf_text), unsafe_allow_html=True)

        markdown_note = build_analyst_note_markdown(
            title=watchlist_name,
            note=note,
            report_date=report_date,
            source_name=f"Watchlist: {watchlist_name}",
            enrichment=enrichment,
        )
        docx_note = build_briefing_docx_bytes(watchlist_name, markdown_note)
        saved_note_paths = save_analyst_note_files(
            title=watchlist_name,
            markdown_text=markdown_note,
            docx_bytes=docx_note,
            report_date=report_date,
            note_kind="watchlist-note",
        )
        download_col1, download_col2 = st.columns(2)
        with download_col1:
            st.download_button(
                "Note Markdown",
                data=markdown_note,
                file_name=saved_note_paths["markdown"].name,
                mime="text/markdown",
                key=f"{widget_key_prefix}_md",
            )
        with download_col2:
            st.download_button(
                "Note DOCX",
                data=docx_note,
                file_name=saved_note_paths["docx"].name,
                mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                key=f"{widget_key_prefix}_docx",
            )

        show_full_note = st.toggle("Show full note", key=f"{widget_key_prefix}_toggle")
        if show_full_note:
            render_analyst_note(note, enrichment=enrichment)


def aggregate_story_enrichment(stories: list[dict]) -> dict:
    threat_actor_map: dict[str, dict] = {}
    cves: list[str] = []
    tactics: list[str] = []
    techniques: list[str] = []

    for story in stories:
        for actor in story.get("threat_actors", []):
            threat_actor_map.setdefault(actor.get("name", ""), actor)
        for cve in story.get("cves", []):
            if cve not in cves:
                cves.append(cve)
        for tactic in story.get("attack_tactics", []):
            if tactic not in tactics:
                tactics.append(tactic)
        for technique in story.get("attack_techniques", []):
            if technique not in techniques:
                techniques.append(technique)

    return {
        "threat_actors": list(threat_actor_map.values()),
        "cves": cves,
        "attack_tactics": tactics,
        "attack_techniques": techniques,
    }


def render_analyst_enrichment(enrichment: dict | None) -> None:
    if not enrichment:
        return

    threat_actors = enrichment.get("threat_actors", [])
    if threat_actors:
        actor_links = []
        for actor in threat_actors:
            if actor.get("mitre_url"):
                actor_links.append(f"[{actor['name']}]({actor['mitre_url']})")
            else:
                actor_links.append(actor["name"])
        st.markdown(f"**Threat actors:** {', '.join(actor_links)}")

    cves = enrichment.get("cves", [])
    if cves:
        cve_details = enrichment.get("cve_details", {})
        cve_links = []
        for cve in cves:
            details = cve_details.get(cve, {})
            if details.get("score") is not None:
                cve_links.append(
                    f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve}) ({details['score']} {details.get('severity', '').title()})"
                )
            else:
                cve_links.append(f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve})")
        st.markdown(f"**CVEs:** {', '.join(cve_links)}")

    techniques = enrichment.get("attack_techniques", [])
    if techniques:
        technique_links = []
        for technique in techniques:
            technique_id = technique.split(" ", 1)[0]
            technique_links.append(f"[{technique}](https://attack.mitre.org/techniques/{technique_id}/)")
        st.markdown(f"**Likely ATT&CK techniques:** {', '.join(technique_links)}")


def render_tone_box(text: str) -> None:
    if not text:
        return
    st.markdown(
        (
            "<div style='margin: 1rem 0 0.25rem 0; padding: 0.85rem 0; "
            "border-top: 2px solid #d0d7de; border-bottom: 2px solid #d0d7de; color: #8a3b12;'>"
            "<div style='font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase; margin-bottom: 0.4rem;'>Mitigation</div>"
            f"{render_first_sentence_bold(text)}"
            "</div>"
        ),
        unsafe_allow_html=True,
    )


def render_analyst_note(note: dict, enrichment: dict | None = None) -> None:
    if note.get("bluf"):
        st.markdown(render_first_sentence_bold(note["bluf"]), unsafe_allow_html=True)

    if note.get("opening_paragraph"):
        st.markdown(render_first_sentence_bold(note["opening_paragraph"]), unsafe_allow_html=True)

    analysis_paragraphs = note.get("analysis_paragraphs", [])
    render_offset_paragraph_bullets(analysis_paragraphs)

    if note.get("mechanism_paragraph"):
        st.write(note["mechanism_paragraph"])

    if note.get("implications_paragraph"):
        st.write(note["implications_paragraph"])

    # Backward compatibility for older note shape.
    for block in note.get("core_analysis", []):
        st.markdown(render_first_sentence_bold(block.get("text", "")), unsafe_allow_html=True)

    if note.get("outlook"):
        st.markdown(render_first_sentence_bold(note["outlook"]), unsafe_allow_html=True)

    render_offset_paragraph_bullets(list(note.get("supporting_outlook_insights", [])))
    render_wildcard_bullets(list(note.get("wildcards", [])))
    render_tone_box(note.get("mitigation_box", ""))
    render_analyst_enrichment(enrichment)


def inject_portal_styles() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background:
                radial-gradient(circle at top left, rgba(175, 221, 255, 0.35), transparent 28%),
                linear-gradient(180deg, #f5f8fc 0%, #eef3f8 100%);
        }
        .block-container {
            padding-top: 1.6rem;
            padding-bottom: 2.25rem;
            max-width: 1380px;
        }
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0f172a 0%, #15233b 100%);
            border-right: 1px solid rgba(255,255,255,0.06);
        }
        [data-testid="stSidebar"] * {
            color: #e5edf7;
        }
        .portal-hero {
            background:
                linear-gradient(135deg, rgba(12, 18, 30, 0.98) 0%, rgba(22, 42, 66, 0.96) 52%, rgba(115, 33, 24, 0.92) 100%);
            border: 1px solid rgba(255,255,255,0.08);
            border-radius: 24px;
            padding: 1.5rem 1.6rem 1.35rem 1.6rem;
            color: #f8fbff;
            box-shadow: 0 20px 40px rgba(15, 23, 42, 0.14);
            margin-bottom: 1rem;
            position: relative;
            overflow: hidden;
        }
        .portal-hero::after {
            content: "";
            position: absolute;
            inset: auto -8% -38% auto;
            width: 340px;
            height: 340px;
            background: radial-gradient(circle, rgba(186, 81, 57, 0.28) 0%, transparent 68%);
            pointer-events: none;
        }
        .portal-kicker {
            font-size: 0.74rem;
            font-weight: 700;
            letter-spacing: 0.16em;
            text-transform: uppercase;
            color: #f9b38e;
            margin-bottom: 0.6rem;
        }
        .portal-title {
            font-size: 2.25rem;
            line-height: 1.04;
            font-weight: 750;
            margin-bottom: 0.55rem;
        }
        .portal-subtitle {
            font-size: 1rem;
            line-height: 1.55;
            color: rgba(240, 247, 255, 0.84);
            max-width: 72rem;
            margin-bottom: 0.95rem;
        }
        .portal-meta-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
        }
        .portal-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            padding: 0.42rem 0.7rem;
            border-radius: 999px;
            background: rgba(255,255,255,0.08);
            border: 1px solid rgba(255,255,255,0.1);
            color: #eef7ff;
            font-size: 0.84rem;
        }
        .portal-live-pill {
            background: rgba(186, 81, 57, 0.18);
            border-color: rgba(255, 181, 154, 0.24);
            color: #ffd7c7;
        }
        .portal-live-dot {
            width: 0.5rem;
            height: 0.5rem;
            border-radius: 999px;
            background: #f97316;
            box-shadow: 0 0 0 6px rgba(249, 115, 22, 0.16);
        }
        .portal-section-label {
            font-size: 0.76rem;
            font-weight: 700;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            color: #8b5e34;
            margin: 0.25rem 0 0.65rem 0;
        }
        .portal-deskline {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            margin: 0.35rem 0 0.65rem 0;
        }
        .portal-deskline::after {
            content: "";
            flex: 1;
            height: 1px;
            background: linear-gradient(90deg, rgba(148, 163, 184, 0.5), rgba(148, 163, 184, 0.04));
        }
        .portal-deskline span {
            font-size: 0.74rem;
            font-weight: 750;
            letter-spacing: 0.16em;
            text-transform: uppercase;
            color: #9a6533;
        }
        .portal-metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 0.8rem;
            margin: 0.2rem 0 1.15rem 0;
        }
        .portal-metric-card {
            background: rgba(255,255,255,0.78);
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 18px;
            padding: 0.9rem 1rem 0.82rem 1rem;
            box-shadow: 0 8px 24px rgba(15, 23, 42, 0.06);
        }
        .portal-metric-label {
            font-size: 0.76rem;
            font-weight: 700;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: #4b5563;
            margin-bottom: 0.32rem;
        }
        .portal-metric-value {
            font-size: 1.65rem;
            line-height: 1;
            font-weight: 760;
            color: #0f172a;
            margin-bottom: 0.28rem;
        }
        .portal-metric-caption {
            font-size: 0.87rem;
            color: #526072;
            line-height: 1.35;
        }
        .portal-sidebar-title {
            font-size: 1.02rem;
            font-weight: 700;
            color: #f8fbff;
            margin-bottom: 0.15rem;
        }
        .portal-sidebar-copy {
            font-size: 0.88rem;
            color: rgba(229, 237, 247, 0.78);
            line-height: 1.45;
            margin-bottom: 0.95rem;
        }
        .portal-sidebar-section {
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            text-transform: uppercase;
            color: #8ecdfb;
            margin: 1rem 0 0.35rem 0;
        }
        div[data-baseweb="tab-list"] {
            gap: 0.35rem;
        }
        button[data-baseweb="tab"] {
            border-radius: 999px;
            background: rgba(255,255,255,0.78);
            border: 1px solid rgba(148, 163, 184, 0.18);
            padding-left: 1rem;
            padding-right: 1rem;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            background: linear-gradient(135deg, #0f172a 0%, #1d4f78 100%);
            color: #f8fbff;
            border-color: rgba(15, 23, 42, 0.12);
        }
        div[data-testid="stExpander"] {
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 18px;
            background: rgba(255,255,255,0.72);
            box-shadow: 0 6px 18px rgba(15, 23, 42, 0.04);
        }
        h2, h3 {
            letter-spacing: -0.02em;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar_shell(domain: DomainConfig, selected_path: Path | None = None) -> None:
    cadence = get_domain_cadence(domain.slug)
    st.sidebar.markdown("<div class='portal-sidebar-title'>Briefing Portal</div>", unsafe_allow_html=True)
    st.sidebar.markdown(
        f"<div class='portal-sidebar-copy'>{html.escape(domain.description)}</div>",
        unsafe_allow_html=True,
    )
    st.sidebar.markdown("<div class='portal-sidebar-section'>Report Controls</div>", unsafe_allow_html=True)
    st.sidebar.caption(f"Domain: {domain.label}")
    st.sidebar.caption(f"Cadence: {cadence} summary")
    if cadence == "Weekly":
        st.sidebar.info(f"{domain.label} is updated weekly. The selected report covers the prior 7-day window.")
    if selected_path is not None:
        st.sidebar.caption(f"Selected file: {selected_path.name}")


def render_portal_header(report: dict) -> None:
    watchlist_count = len(report.get("watchlists", {}))
    failure_count = len(report.get("failures", []))
    source_count = len(report.get("overview", {}))
    report_date = format_editorial_date(report.get("date", ""))
    domain_label = report.get("domain_label", "Cyber Security")
    cadence = get_report_cadence(report)
    cadence_lower = cadence.lower()
    title_text = f"{domain_label} {cadence} Summary"
    if report_date:
        title_text = f"{title_text} | {report_date}"
    st.markdown(
        (
            "<div class='portal-hero'>"
            f"<div class='portal-kicker'>Cyber Desk | {html.escape(cadence)} Briefing Wire</div>"
            f"<div class='portal-title'>{html.escape(title_text)}</div>"
            "<div class='portal-subtitle'>"
            f"A {html.escape(cadence_lower)} intelligence workspace for curated reporting, structured analyst notes, archive chat, and exportable briefing products."
            "</div>"
            "<div class='portal-meta-row'>"
            "<div class='portal-pill portal-live-pill'><span class='portal-live-dot'></span> Live Briefing Deck</div>"
            f"<div class='portal-pill'>Cadence: {html.escape(cadence)} summary</div>"
            f"<div class='portal-pill'>Summary mode: {html.escape(report.get('summary_mode', ''))}</div>"
            f"<div class='portal-pill'>Coverage: {html.escape(report['coverage_window']['start_display'])} to {html.escape(report['coverage_window']['end_display'])}</div>"
            f"<div class='portal-pill'>{source_count} sources</div>"
            f"<div class='portal-pill'>{watchlist_count} watchlists</div>"
            f"<div class='portal-pill'>{failure_count} feed errors</div>"
            "</div>"
            "</div>"
        ),
        unsafe_allow_html=True,
    )


def render_metric_cards(report: dict) -> None:
    total_stories = len(report.get("stories", []))
    top_story_count = len(report.get("top_stories", []))
    watchlist_hits = sum(len(stories) for stories in report.get("watchlists", {}).values())
    analyst_note_count = len(report.get("analyst_notes", {}).get("top_stories", {})) + len(
        report.get("analyst_notes", {}).get("watchlists", {})
    )
    failure_count = len(report.get("failures", []))
    cadence = get_report_cadence(report)
    cadence_lower = cadence.lower()
    cards = [
        ("Stories", str(total_stories), "Curated articles within the current coverage window."),
        ("Top Stories", str(top_story_count), f"Priority items surfaced for the {cadence_lower} brief."),
        ("Watchlist Hits", str(watchlist_hits), "Stories captured across the active watchlists."),
        ("Analyst Notes", str(analyst_note_count), "Narrative assessments available in this report."),
        ("Feed Errors", str(failure_count), "Source or delivery issues flagged during the run."),
    ]
    card_html = "".join(
        (
            "<div class='portal-metric-card'>"
            f"<div class='portal-metric-label'>{html.escape(label)}</div>"
            f"<div class='portal-metric-value'>{html.escape(value)}</div>"
            f"<div class='portal-metric-caption'>{html.escape(caption)}</div>"
            "</div>"
        )
        for label, value, caption in cards
    )
    st.markdown(f"<div class='portal-section-label'>{html.escape(cadence)} Snapshot</div>", unsafe_allow_html=True)
    st.markdown(f"<div class='portal-metric-grid'>{card_html}</div>", unsafe_allow_html=True)


def render_deskline(label: str) -> None:
    st.markdown(f"<div class='portal-deskline'><span>{html.escape(label)}</span></div>", unsafe_allow_html=True)


def render_sidebar_snapshot(report: dict) -> None:
    total_stories = len(report.get("stories", []))
    top_story_count = len(report.get("top_stories", []))
    watchlist_hits = sum(len(stories) for stories in report.get("watchlists", {}).values())
    analyst_note_count = len(report.get("analyst_notes", {}).get("top_stories", {})) + len(
        report.get("analyst_notes", {}).get("watchlists", {})
    )
    failure_count = len(report.get("failures", []))

    st.sidebar.markdown("<div class='portal-sidebar-section'>Desk Snapshot</div>", unsafe_allow_html=True)
    st.sidebar.caption(f"Stories: {total_stories}")
    st.sidebar.caption(f"Top stories: {top_story_count}")
    st.sidebar.caption(f"Watchlist hits: {watchlist_hits}")
    st.sidebar.caption(f"Analyst notes: {analyst_note_count}")
    st.sidebar.caption(f"Feed errors: {failure_count}")

    st.sidebar.markdown("<div class='portal-sidebar-section'>Keyword Monitor</div>", unsafe_allow_html=True)
    st.sidebar.write(", ".join(report.get("keywords", [])))


def list_library_files() -> list[Path]:
    files: list[Path] = []
    for base_dir in [LIBRARY_DIR, BRIEFINGS_DIR]:
        if not base_dir.exists():
            continue
        files.extend(
            sorted(
                [path for path in base_dir.iterdir() if path.is_file() and path.suffix.lower() in {".md", ".docx", ".pdf"}],
                key=lambda path: path.stat().st_mtime,
                reverse=True,
            )
        )

    seen: set[Path] = set()
    ordered_files: list[Path] = []
    for path in files:
        if path not in seen:
            seen.add(path)
            ordered_files.append(path)
    return ordered_files


def render_aiid_snapshot_archive(domain_slug: str) -> None:
    snapshots = collect_aiid_snapshots(domain_slug)
    if not snapshots:
        return

    render_deskline("Incident Archive")
    st.subheader("AI Incident Archive")
    st.caption("Weekly AI Incident Database snapshots backfilled into the portal for longer-range AI Risk analysis.")

    snapshot_dir = get_domain_aiid_snapshot_dir(domain_slug)
    st.caption(f"Snapshot archive folder: {snapshot_dir.resolve()}")

    latest_snapshot = snapshots[0]
    latest_date = latest_snapshot.get("snapshot_date", "")
    latest_count = latest_snapshot.get("incident_count", 0)
    st.markdown(
        f"**Latest snapshot:** {format_editorial_date(latest_date)} | **Incidents captured:** {latest_count}"
    )

    with st.expander("Recent snapshots", expanded=False):
        for snapshot in snapshots[:12]:
            st.markdown(
                f"- **{format_editorial_date(snapshot.get('snapshot_date', ''))}** | "
                f"{snapshot.get('incident_count', 0)} incident entries"
            )


def render_library_tab(domain_slug: str) -> None:
    render_deskline("Strategic Analysis")
    st.subheader("Strategic Analysis")
    st.markdown(
        "This space is reserved for longer-form strategic products that sit above the daily reporting flow. "
        "It is a good place to collect deeper analysis, standing assessments, and polished briefing products without crowding the daily portal."
    )

    intro_col1, intro_col2 = st.columns([1.5, 1])
    with intro_col1:
        st.markdown(
            "- Use this as the future home for strategic essays, recurring assessments, or publishable analysis.\n"
            "- Keep the rest of the portal focused on daily reporting, analyst notes, digests, and briefing production.\n"
            "- When you are ready, we can evolve this into a fuller library or blog without reshaping the core workflow."
        )
    with intro_col2:
        st.caption(f"Strategic Analysis folder: {LIBRARY_DIR.resolve()}")
        st.caption(f"Briefings folder: {BRIEFINGS_DIR.resolve()}")

    if domain_slug == "ai-risk":
        render_aiid_snapshot_archive(domain_slug)

    library_files = list_library_files()
    if not library_files:
        st.info(
            "No strategic analysis files are available yet. When you start placing long-form products in the Library folder, "
            "they can live here alongside exported briefings."
        )
        return

    st.markdown("**Available Products**")
    for file_path in library_files[:20]:
        details_col, action_col = st.columns([3.5, 1])
        with details_col:
            source_label = "Strategic Analysis" if file_path.parent == LIBRARY_DIR else "Briefings"
            updated_label = dt.datetime.fromtimestamp(file_path.stat().st_mtime).strftime("%d %b %Y %I:%M %p")
            st.markdown(f"**{file_path.stem}**")
            st.caption(f"{source_label} | Updated {updated_label}")
        with action_col:
            st.download_button(
                "Download",
                data=file_path.read_bytes(),
                file_name=file_path.name,
                mime="application/octet-stream",
                key=f"library-download-{file_path.as_posix()}",
            )


def build_overview_caption(report: dict) -> str:
    overview = report.get("overview", {})
    source_parts = [f"{source}: {count}" for source, count in overview.items()]
    overview_text = " | ".join(source_parts)
    if report.get("failures"):
        overview_text = f"{overview_text} | Feed errors: {len(report['failures'])}" if overview_text else f"Feed errors: {len(report['failures'])}"
    return overview_text


def matches_filters(story: dict, selected_topics: list[str], selected_sources: list[str], query: str) -> bool:
    story_topics = set(story.get("topics", []))
    if selected_topics and not story_topics.intersection(selected_topics):
        return False
    if selected_sources and story.get("source") not in selected_sources:
        return False
    if query:
        haystack = " ".join(
            [
                story.get("title", ""),
                story.get("summary", ""),
                story.get("source", ""),
                " ".join(story.get("topics", [])),
            ]
        ).lower()
        if query.lower() not in haystack:
            return False
    return True


def main() -> None:
    load_env_file()
    st.set_page_config(page_title="Cyber Security News", layout="wide")
    inject_portal_styles()
    render_auth_gate()
    if not is_authenticated():
        return

    selected_domain_slug = st.sidebar.selectbox(
        "Domain",
        options=list(DOMAIN_CONFIGS.keys()),
        format_func=lambda slug: get_domain_config(slug).label,
        index=list(DOMAIN_CONFIGS.keys()).index(CTI_DOMAIN.slug),
    )
    domain = configure_app_domain(selected_domain_slug)

    report_files = get_report_files(selected_domain_slug)
    if not report_files:
        st.warning(f"No JSON report files found yet for {domain.label} in {domain.data_dir}.")
        if domain.research_sources:
            st.markdown("**Initial source set for this domain**")
            for source_name, source_url in domain.research_sources:
                st.markdown(f"- [{source_name}]({source_url})")
        return

    render_sidebar_shell(domain)
    if get_access_password():
        if st.sidebar.button("Lock Portal"):
            st.session_state["portal_authenticated"] = False
            st.rerun()
    report_index, available_dates = build_report_index(report_files)
    default_report_date = available_dates[-1]
    selected_report_date = st.sidebar.date_input(
        "Report date",
        value=default_report_date,
        min_value=available_dates[0],
        max_value=available_dates[-1],
    )
    selected_path = report_index.get(selected_report_date)
    if selected_path is None:
        nearest_date = min(available_dates, key=lambda date_value: abs((date_value - selected_report_date).days))
        selected_path = report_index[nearest_date]
        st.sidebar.info(
            f"No report exists for {format_editorial_date(selected_report_date)}. Showing {format_editorial_date(nearest_date)} instead."
        )
    report = load_report(selected_path)

    st.sidebar.caption(f"Selected report: {format_editorial_date(selected_path.stem)}")
    topic_options = sorted({topic for story in report["stories"] for topic in story.get("topics", [])})
    source_options = sorted({story.get("source", "") for story in report["stories"] if story.get("source")})
    watchlist_options = sorted(report["watchlists"].keys())
    st.sidebar.markdown("<div class='portal-sidebar-section'>Filters</div>", unsafe_allow_html=True)
    st.sidebar.caption(f"These filters apply only to the selected {get_report_cadence(report).lower()} report.")
    selected_topics = st.sidebar.multiselect("Filter topics", options=topic_options)
    selected_sources = st.sidebar.multiselect("Filter sources", options=source_options)
    selected_watchlists = st.sidebar.multiselect("Filter watchlists", options=watchlist_options)
    query = st.sidebar.text_input("Search stories")
    render_sidebar_snapshot(report)

    render_portal_header(report)

    highlights_tab, daily_brief_tab, analyst_tab, chat_tab, digest_tab, briefing_tab, library_tab = st.tabs(["Highlights", "Reporting", "Analyst Notes", "Chat", "Digest", "Briefing Builder", "Strategic Analysis"])
    with highlights_tab:
        render_deskline("Lead Analysis")
        st.subheader("Lead AI Analyst")
        top_story_lookup = {story["link"]: story for story in report.get("top_stories", [])}
        featured_notes: list[tuple[str, dict, dict]] = []
        for link, note in report.get("analyst_notes", {}).get("top_stories", {}).items():
            story = top_story_lookup.get(link, {})
            if story and not matches_filters(story, selected_topics, selected_sources, query):
                continue
            featured_notes.append((story.get("title", note.get("title", "Top Story Note")), note, story))

        if featured_notes:
            featured_cols = st.columns(2)
            for index, (note_title, note, story) in enumerate(featured_notes[:2]):
                with featured_cols[index % len(featured_cols)]:
                    render_featured_analyst_note(
                        note_title=note_title,
                        note=note,
                        story=story,
                        report_date=report.get("date", ""),
                        widget_key_prefix=f"featured_note_{report.get('date', '')}_{index}",
                    )
            if len(featured_notes) > 2:
                st.caption("Additional top-story analysis is available in the Analyst Notes tab.")
        else:
            st.info("No top story analyst notes matched the current filters for this report.")

        render_deskline("Watchlist Analyst Monitor")
        st.subheader("Featured Watchlist Notes")
        featured_watchlists: list[tuple[str, dict, list[dict]]] = []
        preferred_watchlists = domain.featured_watchlists
        watchlist_notes = report.get("analyst_notes", {}).get("watchlists", {})
        for watchlist_name in preferred_watchlists:
            note = watchlist_notes.get(watchlist_name)
            stories = report.get("watchlists", {}).get(watchlist_name, [])
            if note and (not selected_watchlists or watchlist_name in selected_watchlists):
                featured_watchlists.append((watchlist_name, note, stories))
        for watchlist_name, note in watchlist_notes.items():
            if watchlist_name in preferred_watchlists:
                continue
            if selected_watchlists and watchlist_name not in selected_watchlists:
                continue
            featured_watchlists.append((watchlist_name, note, report.get("watchlists", {}).get(watchlist_name, [])))

        if featured_watchlists:
            watchlist_cols = st.columns(min(2, len(featured_watchlists[:2])))
            for index, (watchlist_name, note, stories) in enumerate(featured_watchlists[:2]):
                with watchlist_cols[index % len(watchlist_cols)]:
                    render_featured_watchlist_note(
                        watchlist_name=watchlist_name,
                        note=note,
                        stories=stories,
                        report_date=report.get("date", ""),
                        widget_key_prefix=f"featured_watchlist_note_{report.get('date', '')}_{index}",
                    )
            if len(featured_watchlists) > 2:
                st.caption("Additional watchlist analysis is available in the Analyst Notes tab.")
        else:
            st.info("No featured watchlist notes matched the current filters for this report.")

        render_deskline("Top Story Reporting")
        st.subheader("Top Story Feed")
        overview_caption = build_overview_caption(report)
        if overview_caption:
            st.caption(overview_caption)
        filtered_top_stories = [
            story
            for story in report["top_stories"]
            if matches_filters(story, selected_topics, selected_sources, query)
        ]
        if filtered_top_stories:
            top_story_cols = st.columns(2)
            for index, story in enumerate(filtered_top_stories):
                with top_story_cols[index % len(top_story_cols)]:
                    render_story_card(story)
        else:
            st.info("No top stories matched the current filters for this report.")

        if report["failures"]:
            st.error("Feed Errors")
            for failure in report["failures"]:
                st.markdown(f"- {failure}")

        st.caption(f"Use the Reporting tab for the complete selected-{get_report_cadence(report).lower()} reporting pull.")

    with daily_brief_tab:
        render_deskline("Reporting Desk")
        st.subheader("Reporting")
        st.caption(f"Full selected-{get_report_cadence(report).lower()} reporting pull across all included stories.")

        filtered_daily_stories = [
            story
            for story in report["stories"]
            if matches_filters(story, selected_topics, selected_sources, query)
        ]
        if filtered_daily_stories:
            for story in filtered_daily_stories:
                render_story_card(story)
        else:
            st.info("No stories matched the current filters for this report.")

        render_deskline("Watchlist Reporting")
        st.subheader("Watchlist Reporting Feed")
        has_watchlist_matches = False
        for watchlist_name, stories in report["watchlists"].items():
            if selected_watchlists and watchlist_name not in selected_watchlists:
                continue
            matching_stories = [
                story for story in stories if matches_filters(story, selected_topics, selected_sources, query)
            ]
            if not matching_stories:
                continue
            has_watchlist_matches = True
            with st.expander(watchlist_name, expanded=watchlist_name in set(domain.featured_watchlists)):
                for story in matching_stories:
                    render_story_card(story)
        if not has_watchlist_matches:
            st.info("No watchlist reporting matched the current filters for this report.")

    with analyst_tab:
        render_deskline("Top Story Analysis")
        st.subheader("Lead AI Analyst")
        top_story_lookup = {story["link"]: story for story in report.get("top_stories", [])}
        for link, note in report.get("analyst_notes", {}).get("top_stories", {}).items():
            story = top_story_lookup.get(link, {})
            if story and not matches_filters(story, selected_topics, selected_sources, query):
                continue
            note_title = story.get("title", note.get("title", "Top Story Note"))
            with st.expander(note_title, expanded=False):
                render_analyst_note(note, enrichment=story)
                markdown_note = build_analyst_note_markdown(
                    title=note_title,
                    note=note,
                    report_date=report.get("date", ""),
                    source_name=story.get("source", "Top Story Note"),
                    story_url=story.get("link", ""),
                    enrichment=story,
                )
                docx_note = build_briefing_docx_bytes(note_title, markdown_note)
                saved_note_paths = save_analyst_note_files(
                    title=note_title,
                    markdown_text=markdown_note,
                    docx_bytes=docx_note,
                    report_date=report.get("date", ""),
                    note_kind="top-story-note",
                )
                st.caption(f"Saved note files to {BRIEFINGS_DIR.resolve()}")
                note_download_col1, note_download_col2 = st.columns(2)
                with note_download_col1:
                    st.download_button(
                        "Download Note Markdown",
                        data=markdown_note,
                        file_name=saved_note_paths["markdown"].name,
                        mime="text/markdown",
                        key=f"top_story_note_md_{report.get('date', '')}_{note_title}",
                    )
                with note_download_col2:
                    st.download_button(
                        "Download Note DOCX",
                        data=docx_note,
                        file_name=saved_note_paths["docx"].name,
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        key=f"top_story_note_docx_{report.get('date', '')}_{note_title}",
                    )

        render_deskline("Watchlist Analysis")
        st.subheader("Watchlist Notes")
        for watchlist_name, note in report.get("analyst_notes", {}).get("watchlists", {}).items():
            if selected_watchlists and watchlist_name not in selected_watchlists:
                continue
            with st.expander(watchlist_name, expanded=watchlist_name in set(domain.featured_watchlists)):
                render_analyst_note(
                    note,
                    enrichment=aggregate_story_enrichment(report.get("watchlists", {}).get(watchlist_name, [])),
                )

    with chat_tab:
        render_deskline("Archive Research Desk")
        st.subheader("Archive Chat")
        st.caption("Ask questions across the stored reports and analyst notes.")
        chat_model = st.selectbox("Chat model", options=[DEFAULT_CHAT_MODEL], index=0)
        date_scope = st.selectbox(
            "Date scope",
            options=["Current report", "Last 7 days", "Last 30 days", "All history", "Custom range"],
            index=1,
        )
        custom_start = None
        custom_end = None
        if date_scope == "Custom range":
            custom_start = st.date_input("Start date", value=dt.date.today() - dt.timedelta(days=14), key="chat_start")
            custom_end = st.date_input("End date", value=dt.date.today(), key="chat_end")
        question = st.text_area(
            "Ask a question",
            placeholder=get_chat_placeholder(selected_domain_slug),
            height=120,
        )
        domain_suggestion = get_domain_switch_suggestion(question, selected_domain_slug)
        if domain_suggestion:
            suggested_slug, suggested_label = domain_suggestion
            st.info(
                f"This question may fit the {suggested_label} domain better. "
                f"Consider switching the sidebar domain to {suggested_label} for stronger retrieval before asking."
            )

        archive_reports = collect_archive_reports(selected_domain_slug)
        documents = build_chat_documents(archive_reports)
        if selected_domain_slug == "ai-risk":
            documents.extend(build_aiid_chat_documents(collect_aiid_snapshots(selected_domain_slug)))
        scoped_documents = filter_documents_by_scope(
            documents,
            date_scope,
            parse_report_date(report.get("date", "")),
            custom_start,
            custom_end,
        )

        if question:
            ranked_documents = rank_chat_documents(question, scoped_documents)
            if not ranked_documents:
                st.info("No clearly relevant archive entries matched that question yet.")
            else:
                if st.button("Ask Archive", type="primary"):
                    with st.spinner("Reviewing the archive..."):
                        try:
                            answer = ask_archive_question(question, ranked_documents, chat_model)
                        except RuntimeError as exc:
                            st.error(str(exc))
                        else:
                            st.markdown(render_chat_answer(answer), unsafe_allow_html=True)

                with st.expander("Context used for the answer", expanded=False):
                    for document in ranked_documents:
                        st.markdown(f"**[{format_editorial_date(document['date'])} | {document['title']}]**")
                        st.caption(f"{document['source']} | {document['kind']}")
                        if document.get("link"):
                            st.markdown(f"[Open source]({document['link']})")
                        st.write(document["content"])

    with digest_tab:
        render_deskline("Thematic Research")
        st.subheader("Digest Builder")
        st.caption("Build a deeper topic digest across multiple reports, notes, and reporting pulls.")
        archive_reports = collect_archive_reports(selected_domain_slug)
        digest_focus_options = get_focus_options(archive_reports)
        digest_default_end = parse_report_date(report.get("date", "")) or dt.date.today()
        digest_default_start = digest_default_end - dt.timedelta(days=14)
        digest_col1, digest_col2, digest_col3 = st.columns([1, 1, 1.1])
        with digest_col1:
            digest_start = st.date_input("Digest start date", value=digest_default_start, key="digest_start")
        with digest_col2:
            digest_end = st.date_input("Digest end date", value=digest_default_end, key="digest_end")
        with digest_col3:
            digest_focus = st.selectbox("Digest focus", options=digest_focus_options, index=0, key="digest_focus")

        digest_include_options = ["stories", "top_stories", "top_story_notes", "watchlist_notes"]
        digest_include_default = ["top_story_notes", "watchlist_notes", "top_stories"]
        if selected_domain_slug == "ai-risk":
            digest_include_options.append("incident_snapshots")
            digest_include_default.append("incident_snapshots")

        digest_include = st.multiselect(
            "Include content",
            options=digest_include_options,
            default=digest_include_default,
            key="digest_include",
        )
        digest_reports = filter_reports_by_range(archive_reports, digest_start, digest_end)
        digest_reports = [report_item for report_item in digest_reports if report_matches_focus(report_item, digest_focus)]
        aiid_snapshots = collect_aiid_snapshots(selected_domain_slug) if selected_domain_slug == "ai-risk" else []
        if aiid_snapshots:
            aiid_snapshots = [
                snapshot
                for snapshot in aiid_snapshots
                if (snapshot_date := parse_report_date(snapshot.get("snapshot_date", "")))
                and digest_start <= snapshot_date <= digest_end
            ]
        st.caption(f"{len(digest_reports)} archived report(s) in scope.")

        if st.button("Generate Digest", type="primary"):
            if not digest_reports and not aiid_snapshots:
                st.info("No archived reports matched that date range and focus selection.")
            elif not digest_include:
                st.info("Select at least one content type to include in the digest.")
            else:
                include_types = set(digest_include)
                with st.spinner("Building digest..."):
                    digest_text = generate_digest_memo(
                        digest_reports,
                        digest_focus,
                        digest_start,
                        digest_end,
                        include_types,
                        DEFAULT_CHAT_MODEL,
                        aiid_snapshots=aiid_snapshots,
                    )
                digest_enrichment = collect_digest_enrichment(
                    digest_reports,
                    digest_focus,
                    include_types,
                    aiid_snapshots=aiid_snapshots,
                )
                digest_markdown = build_digest_markdown(digest_text)
                digest_technical_refs = build_digest_technical_references_markdown(digest_enrichment)
                if digest_technical_refs:
                    digest_markdown = f"{digest_markdown.rstrip()}\n\n{digest_technical_refs}"
                digest_title = f"Digest | {digest_focus} | {digest_start.isoformat()} to {digest_end.isoformat()}"
                digest_docx = build_briefing_docx_bytes(digest_title, digest_markdown)
                digest_saved_paths = save_briefing_files(
                    "Digest",
                    digest_markdown,
                    digest_docx,
                    "digest",
                    digest_focus,
                    digest_start,
                    digest_end,
                )
                st.markdown(render_digest_output(digest_text), unsafe_allow_html=True)
                render_digest_technical_references(digest_enrichment)
                st.caption(f"Saved digest files to {BRIEFINGS_DIR.resolve()}")
                digest_download_col1, digest_download_col2 = st.columns(2)
                with digest_download_col1:
                    st.download_button(
                        "Download Digest Markdown",
                        data=digest_markdown,
                        file_name=digest_saved_paths["markdown"].name,
                        mime="text/markdown",
                        key="digest_md_download",
                    )
                with digest_download_col2:
                    st.download_button(
                        "Download Digest DOCX",
                        data=digest_docx,
                        file_name=digest_saved_paths["docx"].name,
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        key="digest_docx_download",
                    )

                with st.expander("Reports used", expanded=False):
                    for used_report in digest_reports:
                        collected = collect_digest_sources(used_report, digest_focus, include_types)
                        if not any(collected.values()):
                            continue
                        report_date = used_report.get("date", "")
                        artifact_paths = get_report_artifact_paths(report_date)
                        st.markdown(f"**{format_editorial_date(report_date)}**")
                        links = []
                        if artifact_paths["summary"].exists():
                            links.append(f"[Summary]({artifact_paths['summary'].resolve()})")
                        if artifact_paths["json"].exists():
                            links.append(f"[JSON]({artifact_paths['json'].resolve()})")
                        if links:
                            st.markdown(" | ".join(links))
                        if collected["watchlist_notes"]:
                            st.markdown("Watchlist analyst notes:")
                            for entry in collected["watchlist_notes"][:3]:
                                st.markdown(f"- **{entry['name']}**")
                        if collected["top_story_notes"]:
                            st.markdown("Top story analyst notes:")
                            for entry in collected["top_story_notes"][:4]:
                                story = entry.get("story", {})
                                title = entry["note"].get("title", "")
                                if story.get("link"):
                                    st.markdown(f"- [{title}]({story['link']})")
                                else:
                                    st.markdown(f"- {title}")
                        if collected["top_stories"]:
                            st.markdown("Top stories:")
                            for story in collected["top_stories"][:4]:
                                if story.get("link"):
                                    st.markdown(f"- [{story.get('title', '')}]({story['link']})")
                                else:
                                    st.markdown(f"- {story.get('title', '')}")
                        if collected["stories"]:
                            st.markdown("Stories:")
                            for story in collected["stories"][:4]:
                                if story.get("link"):
                                    st.markdown(f"- [{story.get('title', '')}]({story['link']})")
                                else:
                                    st.markdown(f"- {story.get('title', '')}")
                    if aiid_snapshots and "incident_snapshots" in include_types:
                        st.markdown("**AI Incident Database snapshots:**")
                        for snapshot in aiid_snapshots[:8]:
                            st.markdown(
                                f"- **{format_editorial_date(snapshot.get('snapshot_date', ''))}** | "
                                f"{snapshot.get('incident_count', 0)} incident entries"
                            )

    with briefing_tab:
        render_deskline("Briefing Production")
        st.subheader("Briefing Builder")
        st.caption("Build a reusable memo from archived analyst notes and top stories.")
        archive_reports = collect_archive_reports(selected_domain_slug)
        focus_options = get_focus_options(archive_reports)
        briefing_presets = get_briefing_presets(selected_domain_slug)
        default_end = parse_report_date(report.get("date", "")) or dt.date.today()
        default_start = default_end - dt.timedelta(days=7)
        st.markdown("**Saved views:** " + ", ".join(briefing_presets.keys()))
        preset_name = st.selectbox("Saved view", options=list(briefing_presets.keys()))
        preset = briefing_presets[preset_name]
        style_guidance = BRIEFING_STYLE_GUIDANCE.get(preset_name, BRIEFING_STYLE_GUIDANCE["Custom"])
        st.caption(style_guidance["description"])
        preset_focus = preset["focus"] if preset["focus"] in focus_options else "All"
        preset_start = default_end - dt.timedelta(days=preset["days"])
        builder_col1, builder_col2, builder_col3 = st.columns([1, 1, 1.2])
        with builder_col1:
            briefing_start = st.date_input(
                "Start date",
                value=preset_start if preset_name != "Custom" else default_start,
                key=f"briefing_start_{preset_name}",
            )
        with builder_col2:
            briefing_end = st.date_input(
                "End date",
                value=default_end,
                key=f"briefing_end_{preset_name}",
            )
        with builder_col3:
            briefing_focus = st.selectbox(
                "Focus",
                options=focus_options,
                index=focus_options.index(preset_focus) if preset_focus in focus_options else 0,
                key=f"briefing_focus_{preset_name}",
            )

        selected_reports = filter_reports_by_range(archive_reports, briefing_start, briefing_end)
        selected_reports = [report_item for report_item in selected_reports if report_matches_focus(report_item, briefing_focus)]
        st.caption(f"{len(selected_reports)} archived report(s) in scope.")

        if st.button("Build Briefing", type="primary"):
            if not selected_reports:
                st.info("No reports matched that date range and focus selection.")
            else:
                with st.spinner("Building briefing..."):
                    memo = generate_briefing_memo(
                        selected_reports,
                        briefing_focus,
                        briefing_start,
                        briefing_end,
                        DEFAULT_CHAT_MODEL,
                        preset_name,
                    )
                markdown_memo = build_briefing_markdown(memo)
                docx_bytes = build_briefing_docx_bytes(
                    f"{preset_name} Brief | {briefing_start.isoformat()} to {briefing_end.isoformat()}",
                    markdown_memo,
                )
                saved_paths = save_briefing_files(
                    f"{preset_name} Brief",
                    markdown_memo,
                    docx_bytes,
                    preset_name,
                    briefing_focus,
                    briefing_start,
                    briefing_end,
                )
                st.markdown(render_briefing_output(memo), unsafe_allow_html=True)
                st.caption(f"Saved briefing files to {BRIEFINGS_DIR.resolve()}")
                download_col1, download_col2 = st.columns(2)
                with download_col1:
                    st.download_button(
                        "Download Markdown",
                        data=markdown_memo,
                        file_name=saved_paths["markdown"].name,
                        mime="text/markdown",
                    )
                with download_col2:
                    st.download_button(
                        "Download DOCX",
                        data=docx_bytes,
                        file_name=saved_paths["docx"].name,
                        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    )

                with st.expander("Reports used", expanded=False):
                    for used_report in selected_reports:
                        sources = collect_briefing_sources(used_report, briefing_focus)
                        report_date = used_report.get("date", "")
                        artifact_paths = get_report_artifact_paths(report_date)
                        st.markdown(f"**{format_editorial_date(report_date)}**")
                        st.caption(used_report.get("summary_mode", ""))
                        summary_path = artifact_paths["summary"]
                        json_path = artifact_paths["json"]
                        artifact_links = []
                        if summary_path.exists():
                            artifact_links.append(f"[Summary]({summary_path.resolve()})")
                        if json_path.exists():
                            artifact_links.append(f"[JSON]({json_path.resolve()})")
                        if artifact_links:
                            st.markdown(" | ".join(artifact_links))
                        if sources["watchlist_notes"]:
                            st.markdown("Watchlist notes:")
                            for entry in sources["watchlist_notes"]:
                                st.markdown(f"- **{entry['name']}**: {entry['note'].get('title', '')}")
                        if sources["top_story_notes"]:
                            st.markdown("Top story notes:")
                            for entry in sources["top_story_notes"][:3]:
                                story = entry.get("story", {})
                                if story.get("link"):
                                    st.markdown(f"- [{entry['note'].get('title', '')}]({story['link']})")
                                else:
                                    st.markdown(f"- {entry['note'].get('title', '')}")
                        if sources["top_stories"]:
                            st.markdown("Top stories:")
                            for story in sources["top_stories"][:3]:
                                if story.get("link"):
                                    st.markdown(f"- [{story.get('title', '')}]({story['link']})")
                                else:
                                    st.markdown(f"- {story.get('title', '')}")

    with library_tab:
        render_library_tab(selected_domain_slug)


if __name__ == "__main__":
    main()
