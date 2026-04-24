from __future__ import annotations

import argparse
import csv
import datetime as dt
from email.utils import parsedate_to_datetime
import html
import io
import json
import os
import re
import smtplib
import tarfile
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from domains import CTI_DOMAIN, DOMAIN_CONFIGS, DomainConfig, get_domain_config


USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/135.0.0.0 Safari/537.36"
)
MAX_ITEMS_PER_FEED = 5
DEFAULT_OUTPUT_DIR = CTI_DOMAIN.output_dir
DEFAULT_JSON_DIR = CTI_DOMAIN.data_dir
DEFAULT_LOG_DIR = CTI_DOMAIN.log_dir
DEFAULT_ENV_FILE = Path(".env")
OPENAI_API_URL = "https://api.openai.com/v1/responses"
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_OPENAI_MODEL = "gpt-5-mini"
DEFAULT_TOP_STORY_COUNT = 5
DEFAULT_TOTAL_ENTRY_COUNT = 20
DEFAULT_ANALYST_WATCHLISTS = CTI_DOMAIN.analyst_watchlists
OPENAI_TIMEOUT_SECONDS = 60
OPENAI_RETRY_DELAY_SECONDS = 2
DEFAULT_REPORT_TIMEZONE = "America/New_York"
DEFAULT_WINDOW_HOURS = 24
DEFAULT_ANCHOR_HOUR = 6
DEFAULT_KEYWORDS = CTI_DOMAIN.default_keywords
TOPIC_KEYWORDS = CTI_DOMAIN.topic_keywords
TOP_STORY_PRIORITY = CTI_DOMAIN.top_story_priority
HIGHLIGHT_TOPIC_PRIORITY = [topic for topic, _ in TOP_STORY_PRIORITY]
SECONDARY_HIGHLIGHT_TOPICS = CTI_DOMAIN.secondary_highlight_topics
FEEDS = CTI_DOMAIN.feeds
PAGE_SOURCES: dict[str, str] = CTI_DOMAIN.page_sources
ACTIVE_DOMAIN: DomainConfig = CTI_DOMAIN


def active_cadence_label() -> str:
    return "Weekly" if ACTIVE_DOMAIN.default_window_hours >= 168 else "Daily"


def active_report_title(date_label: str | None = None) -> str:
    title = f"{ACTIVE_DOMAIN.label} {active_cadence_label()} Summary"
    if date_label:
        title = f"{title} - {date_label}"
    return title


THREAT_ACTOR_ALIASES = {
    "Volt Typhoon": {"group_id": "G1017", "canonical_name": "Volt Typhoon"},
    "Salt Typhoon": {"group_id": "G1045", "canonical_name": "Salt Typhoon"},
    "Flax Typhoon": {"group_id": "G1038", "canonical_name": "Flax Typhoon"},
    "Lazarus": {"group_id": "G0032", "canonical_name": "Lazarus Group"},
    "APT29": {"group_id": "G0016", "canonical_name": "APT29"},
    "Cozy Bear": {"group_id": "G0016", "canonical_name": "APT29"},
    "APT28": {"group_id": "G0007", "canonical_name": "APT28"},
    "Fancy Bear": {"group_id": "G0007", "canonical_name": "APT28"},
    "Sandworm": {"group_id": "G0034", "canonical_name": "Sandworm Team"},
    "Mustang Panda": {"group_id": "G0129", "canonical_name": "Mustang Panda"},
    "Scarlet Mimic": {"group_id": "G0029", "canonical_name": "Scarlet Mimic"},
    "Red Menshen": {"group_id": "", "canonical_name": "Red Menshen"},
    "UNC3886": {"group_id": "G1032", "canonical_name": "UNC3886"},
    "Storm-1175": {"group_id": "", "canonical_name": "Storm-1175"},
}

ATTACK_TACTIC_RULES = {
    "Initial Access": ["phishing", "spear-phishing", "exploit public-facing", "initial access", "watering hole"],
    "Execution": ["powershell", "command shell", "script", "macro", "execution"],
    "Persistence": ["persistence", "scheduled task", "startup item", "web shell", "backdoor"],
    "Privilege Escalation": ["privilege escalation", "elevation", "sudo", "token theft"],
    "Defense Evasion": ["defense evasion", "living-off-the-land", "lolbin", "obfuscation", "disable security"],
    "Credential Access": ["credential theft", "password", "token", "cookie", "credentials"],
    "Discovery": ["reconnaissance", "discovery", "enumeration", "scan", "scanning"],
    "Lateral Movement": ["lateral movement", "rmm", "remote management", "pivot"],
    "Collection": ["collect", "exfiltration staging", "surveillance"],
    "Command and Control": ["command and control", "c2", "beacon", "botnet"],
    "Exfiltration": ["exfiltration", "data theft", "steal data", "data leak"],
    "Impact": ["ransomware", "wiper", "disruption", "destructive", "impact"],
}

ATTACK_TECHNIQUE_RULES = {
    "T1566 Phishing": ["phishing", "spear-phishing"],
    "T1190 Exploit Public-Facing Application": ["exploit public-facing", "public-facing", "vpn", "netscaler", "big-ip", "gateway"],
    "T1078 Valid Accounts": ["valid accounts", "compromised account", "stolen credentials"],
    "T1550 Use Alternate Authentication Material": ["token", "cookie", "session hijack", "office tokens"],
    "T1059 Command and Scripting Interpreter": ["powershell", "command shell", "script", "bash"],
    "T1219 Remote Access Software": ["rmm", "remote management", "screenconnect", "anydesk", "teamviewer"],
    "T1003 OS Credential Dumping": ["credential theft", "credential dumping", "lsass", "password hashes"],
    "T1021 Remote Services": ["remote services", "rdp", "ssh", "lateral movement"],
    "T1486 Data Encrypted for Impact": ["ransomware", "encrypted for impact"],
    "T1485 Data Destruction": ["wiper", "destructive", "data destruction"],
}

CVSS_CACHE: dict[str, dict] = {}


@dataclass
class NewsItem:
    source: str
    title: str
    link: str
    published: str
    published_at: dt.datetime | None
    summary: str
    full_summary: str


def configure_domain(domain_slug: str) -> DomainConfig:
    global ACTIVE_DOMAIN
    global DEFAULT_OUTPUT_DIR
    global DEFAULT_JSON_DIR
    global DEFAULT_LOG_DIR
    global DEFAULT_ANALYST_WATCHLISTS
    global DEFAULT_KEYWORDS
    global TOPIC_KEYWORDS
    global TOP_STORY_PRIORITY
    global HIGHLIGHT_TOPIC_PRIORITY
    global SECONDARY_HIGHLIGHT_TOPICS
    global FEEDS
    global PAGE_SOURCES

    ACTIVE_DOMAIN = get_domain_config(domain_slug)
    DEFAULT_OUTPUT_DIR = ACTIVE_DOMAIN.output_dir
    DEFAULT_JSON_DIR = ACTIVE_DOMAIN.data_dir
    DEFAULT_LOG_DIR = ACTIVE_DOMAIN.log_dir
    DEFAULT_ANALYST_WATCHLISTS = ACTIVE_DOMAIN.analyst_watchlists
    DEFAULT_KEYWORDS = ACTIVE_DOMAIN.default_keywords
    TOPIC_KEYWORDS = ACTIVE_DOMAIN.topic_keywords
    TOP_STORY_PRIORITY = ACTIVE_DOMAIN.top_story_priority
    HIGHLIGHT_TOPIC_PRIORITY = [topic for topic, _ in TOP_STORY_PRIORITY]
    SECONDARY_HIGHLIGHT_TOPICS = ACTIVE_DOMAIN.secondary_highlight_topics
    FEEDS = ACTIVE_DOMAIN.feeds
    PAGE_SOURCES = ACTIVE_DOMAIN.page_sources
    return ACTIVE_DOMAIN


def parse_iso_or_date(value: str) -> dt.datetime | None:
    cleaned = (value or "").strip()
    if not cleaned:
        return None
    try:
        normalized = cleaned.replace("Z", "+00:00")
        parsed = dt.datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except ValueError:
        pass
    try:
        parsed_date = dt.date.fromisoformat(cleaned[:10])
        return dt.datetime.combine(parsed_date, dt.time.min, tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def get_openai_api_key() -> str:
    return os.environ.get("OPENAI_API_KEY", "").strip()


def get_env(name: str) -> str:
    return os.environ.get(name, "").strip()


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


def split_recipients(value: str) -> list[str]:
    if not value:
        return []
    return [entry.strip() for entry in re.split(r"[;,]", value) if entry.strip()]


def parse_topic_priority(value: str) -> list[tuple[str, int]]:
    if not value:
        return TOP_STORY_PRIORITY

    parsed: list[tuple[str, int]] = []
    for entry in value.split(","):
        item = entry.strip()
        if not item:
            continue

        if ":" in item:
            topic_name, raw_weight = item.split(":", 1)
            topic_name = topic_name.strip()
            raw_weight = raw_weight.strip()
            if not topic_name:
                continue
            try:
                parsed.append((topic_name, int(raw_weight)))
            except ValueError:
                continue
        else:
            parsed.append((item, 50))

    return parsed or TOP_STORY_PRIORITY


def write_run_log(run_date: dt.date, lines: list[str], log_dir: Path = DEFAULT_LOG_DIR) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{run_date.isoformat()}.log"
    log_path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")
    return log_path


def build_json_payload(
    run_date: dt.date,
    items: list[NewsItem],
    failures: list[str],
    used_ai: bool,
    keywords: list[str],
    topic_matches: dict[str, list[NewsItem]],
    top_story_briefs: dict[str, str],
    analyst_notes: dict,
    window_start: dt.datetime,
    window_end: dt.datetime,
    window_start_label: str,
    window_end_label: str,
) -> dict:
    top_stories = select_top_stories(items, limit=DEFAULT_TOP_STORY_COUNT)
    overview = count_by_source(items)

    return {
        "title": active_report_title(run_date.isoformat()),
        "date": run_date.isoformat(),
        "domain": ACTIVE_DOMAIN.slug,
        "domain_label": ACTIVE_DOMAIN.label,
        "domain_description": ACTIVE_DOMAIN.description,
        "summary_mode": "AI-generated" if used_ai else "Basic feed summaries",
        "coverage_window": {
            "start_utc": window_start.isoformat(),
            "end_utc": window_end.isoformat(),
            "start_display": format_window_display(window_start, window_start_label),
            "end_display": format_window_display(window_end, window_end_label),
        },
        "keywords": keywords,
        "overview": overview,
        "top_stories": [
            {
                "title": item.title,
                "link": item.link,
                "source": item.source,
                "published": item.published,
                "summary": top_story_briefs.get(item.link, item.full_summary),
                "topics": get_matching_topics(item),
                **build_story_enrichment(item),
            }
            for item in top_stories
        ],
        "watchlists": {
            topic_name: [
                {
                    "title": item.title,
                    "link": item.link,
                    "source": item.source,
                    "published": item.published,
                    "summary": item.summary,
                    "topics": get_matching_topics(item),
                    **build_story_enrichment(item),
                }
                for item in topic_items
            ]
            for topic_name, topic_items in topic_matches.items()
        },
        "analyst_notes": analyst_notes,
        "stories": [
            {
                "title": item.title,
                "link": item.link,
                "source": item.source,
                "published": item.published,
                "summary": item.summary,
                "full_summary": item.full_summary,
                "topics": get_matching_topics(item),
                **build_story_enrichment(item),
            }
            for item in items
        ],
        "failures": failures,
    }


def save_json_report(payload: dict, output_dir: Path, run_date: dt.date) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"{run_date.isoformat()}.json"
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path


def extract_json_object(raw_text: str) -> dict:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("No JSON object found in model output.")
    return json.loads(text[start : end + 1])


def extract_response_text(response_json: dict) -> str:
    direct_text = str(response_json.get("output_text", "")).strip()
    if direct_text:
        return direct_text

    chunks: list[str] = []
    for output_item in response_json.get("output", []):
        if isinstance(output_item, dict) and isinstance(output_item.get("content"), list):
            for content_item in output_item["content"]:
                if not isinstance(content_item, dict):
                    continue
                text_value = content_item.get("text", "")
                if isinstance(text_value, str) and text_value.strip():
                    chunks.append(text_value.strip())
                elif isinstance(text_value, dict):
                    nested_text = str(text_value.get("value", "")).strip()
                    if nested_text:
                        chunks.append(nested_text)

    return "\n".join(chunks).strip()


def sentence_case(text: str) -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    return cleaned[0].upper() + cleaned[1:]


def normalize_prose_text(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "")).strip()
    if not cleaned:
        return ""
    cleaned = re.sub(r"\s*;\s*", ". ", cleaned)
    cleaned = re.sub(r"\s*:\s*", ". ", cleaned)
    cleaned = re.sub(r"\.\s*\.", ".", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return sentence_case(cleaned)


def normalize_outlook_text(text: str) -> str:
    cleaned = normalize_prose_text(text)
    if not cleaned:
        return ""
    cleaned = re.sub(
        r"^(Over|In)\s+the\s+next\s+6[\-–]12\s+months[, ]*",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).strip()
    return sentence_case(cleaned)


def strip_repetitive_outlook_leads(text: str) -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return ""
    cleaned = re.sub(
        r"^(Over|In)\s+the\s+next\s+6(?:\s+to\s+|\s*[-–]\s*|\s*[\u00E2]\u20AC[\u201C]?\s*)12\s+months[, ]*",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).strip()
    cleaned = re.sub(
        r"^(Over|In)\s+the\s+next\s+year[, ]*",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).strip()
    return sentence_case(cleaned)


def build_ransomware_victim_context(items: list[NewsItem]) -> str:
    if not items:
        return ""

    context_lines: list[str] = []
    for item in items[:4]:
        summary = normalize_prose_text(item.full_summary or item.summary)
        if not summary:
            continue
        context_lines.append(
            f"- {item.title} | Victim context: {summary}"
        )
    return "\n".join(context_lines)


def normalize_analyst_note(note: dict, title: str, scope: str, summary: str) -> dict:
    fallback = fallback_analyst_note(title, scope, summary)
    normalized = dict(fallback)
    normalized.update(note or {})

    paragraphs = normalized.get("analysis_paragraphs", [])
    if not isinstance(paragraphs, list):
        paragraphs = []
    paragraphs = [str(item).strip() for item in paragraphs if str(item).strip()]

    legacy_paragraphs = []
    for key in ("mechanism_paragraph", "implications_paragraph"):
        value = str(normalized.get(key, "")).strip()
        if value:
            legacy_paragraphs.append(value)

    while len(paragraphs) < 3:
        next_paragraph = legacy_paragraphs.pop(0) if legacy_paragraphs else fallback["analysis_paragraphs"][len(paragraphs)]
        paragraphs.append(next_paragraph)

    normalized["analysis_paragraphs"] = paragraphs[:3]

    insights = normalized.get("supporting_outlook_insights", [])
    if not isinstance(insights, list):
        insights = []
    insights = [str(item).strip() for item in insights if str(item).strip()]
    while len(insights) < 3:
        insights.append(fallback["supporting_outlook_insights"][len(insights)])
    normalized["supporting_outlook_insights"] = insights[:3]

    wildcards = normalized.get("wildcards", [])
    if not isinstance(wildcards, list):
        wildcards = []
    wildcards = [str(item).strip() for item in wildcards if str(item).strip()]
    while len(wildcards) < 2:
        wildcards.append(fallback["wildcards"][len(wildcards)])
    normalized["wildcards"] = wildcards[:2]

    normalized["title"] = str(normalized.get("title", title)).strip() or title
    normalized["scope"] = str(normalized.get("scope", scope)).strip() or scope
    normalized["confidence"] = str(normalized.get("confidence", "Moderate")).strip() or "Moderate"
    normalized["bluf"] = normalize_prose_text(str(normalized.get("bluf", summary)).strip() or summary)
    normalized["opening_paragraph"] = normalize_prose_text(str(normalized.get("opening_paragraph", "")).strip())
    normalized["analysis_paragraphs"] = [normalize_prose_text(item) for item in normalized["analysis_paragraphs"]]
    normalized["supporting_outlook_insights"] = [normalize_prose_text(item) for item in normalized["supporting_outlook_insights"]]
    normalized["wildcards"] = [normalize_prose_text(item) for item in normalized["wildcards"]]
    normalized["outlook"] = strip_repetitive_outlook_leads(
        normalize_outlook_text(str(normalized.get("outlook", fallback["outlook"])))
    )
    normalized["mitigation_box"] = normalize_prose_text(str(normalized.get("mitigation_box", fallback["mitigation_box"])))
    return normalized


def fetch_url(url: str, extra_headers: dict[str, str] | None = None) -> bytes:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }
    if extra_headers:
        headers.update(extra_headers)
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read()


def fetch_feed_xml(url: str) -> bytes:
    return fetch_url(url)


def clean_html(raw_text: str) -> str:
    text = html.unescape(raw_text or "")
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def text_matches_keyword(text: str, keyword: str) -> bool:
    normalized_text = (text or "").lower()
    normalized_keyword = (keyword or "").strip().lower()
    if not normalized_text or not normalized_keyword:
        return False
    pattern = rf"(?<![a-z0-9]){re.escape(normalized_keyword)}(?![a-z0-9])"
    return re.search(pattern, normalized_text) is not None


def extract_cves(text: str) -> list[str]:
    seen: set[str] = set()
    matches: list[str] = []
    for match in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", text or "", flags=re.IGNORECASE):
        normalized = match.upper()
        if normalized not in seen:
            seen.add(normalized)
            matches.append(normalized)
    return matches


def extract_threat_actors(text: str) -> list[dict]:
    matches: list[dict] = []
    lowered = (text or "").lower()
    seen: set[str] = set()
    for alias, metadata in THREAT_ACTOR_ALIASES.items():
        if alias.lower() in lowered:
            key = metadata["canonical_name"]
            if key in seen:
                continue
            seen.add(key)
            group_id = metadata["group_id"]
            matches.append(
                {
                    "name": metadata["canonical_name"],
                    "group_id": group_id,
                    "mitre_url": f"https://attack.mitre.org/groups/{group_id}/" if group_id else "",
                }
            )
    return matches


def extract_attack_tactics(text: str) -> list[str]:
    lowered = (text or "").lower()
    matches: list[str] = []
    for tactic, keywords in ATTACK_TACTIC_RULES.items():
        if any(keyword in lowered for keyword in keywords):
            matches.append(tactic)
    return matches


def extract_attack_techniques(text: str) -> list[str]:
    lowered = (text or "").lower()
    matches: list[str] = []
    for technique, keywords in ATTACK_TECHNIQUE_RULES.items():
        if any(keyword in lowered for keyword in keywords):
            matches.append(technique)
    return matches


def fetch_cvss_details(cve_id: str) -> dict:
    cached = CVSS_CACHE.get(cve_id)
    if cached is not None:
        return cached

    url = f"{NVD_CVE_API_URL}?cveId={urllib.parse.quote(cve_id)}"
    try:
        response_bytes = fetch_url(url, extra_headers={"Accept": "application/json"})
        response_json = json.loads(response_bytes.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        CVSS_CACHE[cve_id] = {}
        return {}

    vulnerabilities = response_json.get("vulnerabilities", [])
    if not vulnerabilities:
        CVSS_CACHE[cve_id] = {}
        return {}

    metrics = vulnerabilities[0].get("cve", {}).get("metrics", {})
    for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metric_entries = metrics.get(metric_key, [])
        if not metric_entries:
            continue
        metric = metric_entries[0]
        cvss_data = metric.get("cvssData", {})
        details = {
            "score": cvss_data.get("baseScore"),
            "severity": metric.get("baseSeverity") or cvss_data.get("baseSeverity", ""),
            "vector": cvss_data.get("vectorString", ""),
            "version": cvss_data.get("version", ""),
        }
        CVSS_CACHE[cve_id] = details
        return details

    CVSS_CACHE[cve_id] = {}
    return {}


def build_story_enrichment(item: NewsItem) -> dict:
    text = " ".join([item.title, item.summary, item.full_summary])
    cves = extract_cves(text)
    cve_details = {cve: fetch_cvss_details(cve) for cve in cves}
    return {
        "cves": cves,
        "cve_links": [f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cves],
        "cve_details": cve_details,
        "threat_actors": extract_threat_actors(text),
        "attack_tactics": extract_attack_tactics(text),
        "attack_techniques": extract_attack_techniques(text),
    }


def shorten(text: str, length: int = 180) -> str:
    cleaned = clean_html(text)
    if len(cleaned) <= length:
        return cleaned
    shortened = cleaned[: length - 3].rsplit(" ", 1)[0]
    return f"{shortened}..."


def parse_published_at(raw_value: str) -> dt.datetime | None:
    value = clean_html(raw_value)
    if not value:
        return None

    try:
        published_at = parsedate_to_datetime(value)
        if published_at.tzinfo is None:
            published_at = published_at.replace(tzinfo=dt.timezone.utc)
        return published_at
    except (TypeError, ValueError, IndexError):
        pass

    try:
        normalized = value.replace("Z", "+00:00")
        published_at = dt.datetime.fromisoformat(normalized)
        if published_at.tzinfo is None:
            published_at = published_at.replace(tzinfo=dt.timezone.utc)
        return published_at
    except ValueError:
        return None


def get_first_text(element: ET.Element, names: Iterable[str]) -> str:
    for name in names:
        found = element.find(name)
        if found is not None and found.text:
            return found.text.strip()
    return ""


def parse_feed(source: str, xml_bytes: bytes, limit: int) -> list[NewsItem]:
    root = ET.fromstring(xml_bytes)
    items: list[NewsItem] = []

    for entry in root.findall(".//item")[:limit]:
        title = get_first_text(entry, ["title"]) or "Untitled article"
        link = get_first_text(entry, ["link"])
        published = get_first_text(entry, ["pubDate", "published", "updated"]) or "No date listed"
        description = get_first_text(
            entry,
            [
                "description",
                "{http://purl.org/rss/1.0/modules/content/}encoded",
                "summary",
            ],
        )

        if not link:
            continue

        full_summary = clean_html(description or title)

        items.append(
            NewsItem(
                source=source,
                title=clean_html(title),
                link=link.strip(),
                published=clean_html(published),
                published_at=parse_published_at(published),
                summary=shorten(full_summary),
                full_summary=full_summary,
            )
        )

    if items:
        return items

    atom_entries = root.findall(".//{http://www.w3.org/2005/Atom}entry")
    for entry in atom_entries[:limit]:
        title = get_first_text(entry, ["{http://www.w3.org/2005/Atom}title"]) or "Untitled article"
        link = ""
        for link_element in entry.findall("{http://www.w3.org/2005/Atom}link"):
            href = link_element.attrib.get("href", "").strip()
            rel = link_element.attrib.get("rel", "alternate")
            if href and rel in {"alternate", ""}:
                link = href
                break
        published = (
            get_first_text(entry, ["{http://www.w3.org/2005/Atom}published"])
            or get_first_text(entry, ["{http://www.w3.org/2005/Atom}updated"])
            or "No date listed"
        )
        description = (
            get_first_text(entry, ["{http://www.w3.org/2005/Atom}summary"])
            or get_first_text(entry, ["{http://www.w3.org/2005/Atom}content"])
        )

        if not link:
            continue

        full_summary = clean_html(description or title)
        items.append(
            NewsItem(
                source=source,
                title=clean_html(title),
                link=link.strip(),
                published=clean_html(published),
                published_at=parse_published_at(published),
                summary=shorten(full_summary),
                full_summary=full_summary,
            )
        )

    return items


def build_news_item(
    source: str,
    title: str,
    link: str,
    published: str,
    summary: str,
) -> NewsItem:
    full_summary = clean_html(summary or title)
    return NewsItem(
        source=source,
        title=clean_html(title),
        link=link.strip(),
        published=clean_html(published),
        published_at=parse_published_at(published),
        summary=shorten(full_summary),
        full_summary=full_summary,
    )


def resolve_url(base_url: str, link: str) -> str:
    return urllib.parse.urljoin(base_url, link.strip())


def parse_ai_incident_database_page(html_text: str, limit: int) -> list[NewsItem]:
    items: list[NewsItem] = []
    pattern = re.compile(
        r'<a[^>]+href="(?P<link>/[^"]+)"[^>]*>\s*Incident\s+\d+:\s*(?P<title>[^<]+)</a>.*?'
        r'<a[^>]+href="https?://[^"]+"[^>]*>(?P<source_domain>[^<]+)</a>\s*(?P<date>\d{4}-\d{2}-\d{2})\s*'
        r'(?P<summary>.*?)(?:<a[^>]*>Read More</a>|</article>|<h5|<h4)',
        flags=re.IGNORECASE | re.DOTALL,
    )
    for match in pattern.finditer(html_text):
        items.append(
            build_news_item(
                source="AI Incident Database",
                title=clean_html(match.group("title")),
                link=resolve_url("https://incidentdatabase.ai", match.group("link")),
                published=match.group("date"),
                summary=clean_html(match.group("summary")),
            )
        )
        if len(items) >= limit:
            break
    return items


def parse_microsoft_ai_threats_page(html_text: str, limit: int) -> list[NewsItem]:
    items: list[NewsItem] = []
    link_pattern = re.compile(
        r'<a[^>]+href="(?P<link>https://www\.microsoft\.com/en-us/security/blog/\d{4}/\d{2}/\d{2}/[^"]+/?)"[^>]*>\s*(?P<title>[^<]+?)\s*</a>',
        flags=re.IGNORECASE,
    )
    seen_links: set[str] = set()
    for match in link_pattern.finditer(html_text):
        link = match.group("link").strip()
        if link in seen_links:
            continue
        seen_links.add(link)
        title = clean_html(match.group("title"))
        before_window = html_text[max(0, match.start() - 400):match.start()]
        after_window = html_text[match.end():match.end() + 800]
        date_match = re.search(r"([A-Za-z]+ \d{1,2}(?:, \d{4})?)", before_window)
        summary_text = clean_html(after_window)
        summary_text = re.sub(r"^\d+\s+min read\s*", "", summary_text, flags=re.IGNORECASE).strip()
        items.append(
            build_news_item(
                source="Microsoft AI Threats",
                title=title,
                link=link,
                published=date_match.group(1) if date_match else "No date listed",
                summary=summary_text or title,
            )
        )
        if len(items) >= limit:
            break
    return items


def parse_csa_research_page(html_text: str, limit: int) -> list[NewsItem]:
    items: list[NewsItem] = []
    pattern = re.compile(
        r'<a[^>]+href="(?P<link>/research/(?:publications|projects)/[^"]+)"[^>]*>\s*(?P<title>[^<]+)\s*</a>.*?'
        r'Release Date:\s*(?P<date>\d{2}/\d{2}/\d{4})\s*(?P<summary>.*?)(?:Request to download|Download Now|View All)',
        flags=re.IGNORECASE | re.DOTALL,
    )
    seen_links: set[str] = set()
    for match in pattern.finditer(html_text):
        link = resolve_url("https://cloudsecurityalliance.org", match.group("link"))
        if link in seen_links:
            continue
        seen_links.add(link)
        items.append(
            build_news_item(
                source="Cloud Security Alliance Research",
                title=clean_html(match.group("title")),
                link=link,
                published=match.group("date"),
                summary=clean_html(match.group("summary")),
            )
        )
        if len(items) >= limit:
            break
    return items


def parse_ic3_psa_page(html_text: str, limit: int) -> list[NewsItem]:
    items: list[NewsItem] = []
    pattern = re.compile(
        r"<a[^>]+href=\"(?P<link>/PSA/[^\"]+)\"[^>]*>(?P<title>[^<]+)</a>(?P<trailing>.*?)",
        flags=re.IGNORECASE | re.DOTALL,
    )
    for match in pattern.finditer(html_text):
        trailing = match.group("trailing")[:300]
        date_match = re.search(r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{2}\s+[A-Za-z]{3}\s+\d{4}", trailing)
        if not date_match:
            continue
        items.append(
            build_news_item(
                source="IC3 Public Service Announcements",
                title=match.group("title"),
                link=f"https://www.ic3.gov{match.group('link')}",
                published=date_match.group(0),
                summary=match.group("title"),
            )
        )
        if len(items) >= limit:
            break
    return items


def parse_nsa_advisories_page(html_text: str, limit: int) -> list[NewsItem]:
    items: list[NewsItem] = []
    pattern = re.compile(
        r"<a[^>]+href=\"(?P<link>https://media\.defense\.gov[^\"]+)\"[^>]*>(?P<title>[^<]+)</a>\s*</td>\s*<td[^>]*>\s*(?P<date>\d{1,2}/\d{1,2}/\d{4})",
        flags=re.IGNORECASE,
    )
    for match in pattern.finditer(html_text):
        items.append(
            build_news_item(
                source="NSA Cybersecurity Advisories",
                title=match.group("title"),
                link=match.group("link"),
                published=match.group("date"),
                summary=match.group("title"),
            )
        )
        if len(items) >= limit:
            break
    return items


def parse_page_source(source: str, html_bytes: bytes, limit: int) -> list[NewsItem]:
    html_text = html_bytes.decode("utf-8", errors="replace")
    if source == "AI Incident Database":
        return parse_ai_incident_database_page(html_text, limit)
    if source == "Microsoft AI Threats":
        return parse_microsoft_ai_threats_page(html_text, limit)
    if source == "Cloud Security Alliance Research":
        return parse_csa_research_page(html_text, limit)
    if source == "IC3 Public Service Announcements":
        return parse_ic3_psa_page(html_text, limit)
    if source == "NSA Cybersecurity Advisories":
        return parse_nsa_advisories_page(html_text, limit)
    return []


def find_archive_member(archive: tarfile.TarFile, candidate_names: list[str]) -> tarfile.ExFileObject | None:
    members = archive.getmembers()
    member_names = {member.name for member in members}

    for candidate in candidate_names:
        if candidate in member_names:
            return archive.extractfile(candidate)

    lowered_lookup = {name.lower(): name for name in member_names}
    for candidate in candidate_names:
        actual_name = lowered_lookup.get(candidate.lower())
        if actual_name:
            return archive.extractfile(actual_name)

    suffix_matches: list[str] = []
    normalized_candidates = tuple(candidate.replace("\\", "/").lower() for candidate in candidate_names)
    for member_name in member_names:
        lowered_member = member_name.replace("\\", "/").lower()
        if lowered_member.endswith(normalized_candidates):
            suffix_matches.append(member_name)

    if suffix_matches:
        return archive.extractfile(sorted(suffix_matches)[0])
    return None


def parse_aiid_snapshot(snapshot_path: Path, limit: int | None = None) -> list[NewsItem]:
    incidents_by_id: dict[str, dict] = {}
    reports_by_id: dict[str, dict] = {}
    classifications_by_incident: dict[str, list[dict]] = {}

    with tarfile.open(snapshot_path, mode="r:*") as archive:
        incidents_member = find_archive_member(
            archive,
            [
                "mongodump_full_snapshot/incidents.csv",
                "mongodump/incidents.csv",
                "incidents.csv",
            ],
        )
        reports_member = find_archive_member(
            archive,
            [
                "mongodump_full_snapshot/reports.csv",
                "mongodump/reports.csv",
                "reports.csv",
            ],
        )
        mit_member = find_archive_member(
            archive,
            [
                "mongodump_full_snapshot/classifications_MIT.csv",
                "mongodump/classifications_MIT.csv",
                "mongodump/classifications_cset.csv",
                "classifications_MIT.csv",
                "classifications_cset.csv",
            ],
        )
        if not incidents_member:
            return []

        incidents_reader = csv.DictReader(io.TextIOWrapper(incidents_member, encoding="utf-8"))
        for row in incidents_reader:
            incident_id = (
                row.get("incident_id")
                or row.get("Incident ID")
                or row.get("id")
                or ""
            ).strip()
            if incident_id:
                incidents_by_id[incident_id] = row

        if reports_member:
            reports_reader = csv.DictReader(io.TextIOWrapper(reports_member, encoding="utf-8"))
            for row in reports_reader:
                report_number = (
                    row.get("report_number")
                    or row.get("Report Number")
                    or row.get("id")
                    or ""
                ).strip()
                if report_number:
                    reports_by_id[report_number] = row

        if mit_member:
            mit_reader = csv.DictReader(io.TextIOWrapper(mit_member, encoding="utf-8"))
            for row in mit_reader:
                incident_id = (
                    row.get("Incident ID")
                    or row.get("incident_id")
                    or row.get("id")
                    or ""
                ).strip()
                if incident_id:
                    classifications_by_incident.setdefault(incident_id, []).append(row)

    ranked_incidents = sorted(
        incidents_by_id.values(),
        key=lambda row: parse_iso_or_date(row.get("date", "")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc),
        reverse=True,
    )

    items: list[NewsItem] = []
    max_candidates = len(ranked_incidents) if limit is None else max(limit * 3, limit)
    for row in ranked_incidents[:max_candidates]:
        incident_id = (
            row.get("incident_id")
            or row.get("Incident ID")
            or row.get("id")
            or ""
        ).strip()
        title = clean_html(row.get("title", "") or f"AI Incident {incident_id}")
        description = clean_html(row.get("description", "") or title)
        published_raw = row.get("date", "") or row.get("Date", "")
        published_at = parse_iso_or_date(published_raw)
        published_label = published_raw or "No date listed"
        linked_report_numbers = re.findall(r"\d+", row.get("reports", "") or "")
        linked_reports = [reports_by_id[number] for number in linked_report_numbers if number in reports_by_id]
        linked_report = linked_reports[0] if linked_reports else {}
        linked_url = (
            linked_report.get("url", "")
            or linked_report.get("URL", "")
            or f"https://incidentdatabase.ai/cite/{incident_id}"
        )
        linked_domain = linked_report.get("source_domain", "") or linked_report.get("Source Domain", "")

        classification_rows = classifications_by_incident.get(incident_id, [])
        risk_summaries = []
        for classification in classification_rows[:3]:
            risk_domain = clean_html(
                classification.get("Risk Domain", "")
                or classification.get("risk_domain", "")
                or classification.get("Taxonomy", "")
            )
            risk_subdomain = clean_html(
                classification.get("Risk Subdomain", "")
                or classification.get("risk_subdomain", "")
                or classification.get("Subtaxonomy", "")
            )
            if risk_domain and risk_subdomain:
                risk_summaries.append(f"{risk_domain} / {risk_subdomain}")
            elif risk_domain:
                risk_summaries.append(risk_domain)

        summary_parts = [description]
        if linked_domain:
            summary_parts.append(f"Primary report source: {linked_domain}.")
        if risk_summaries:
            summary_parts.append(f"Risk classification: {'; '.join(risk_summaries)}.")

        full_summary = " ".join(part for part in summary_parts if part).strip()
        items.append(
            NewsItem(
                source="AI Incident Database Snapshot",
                title=title,
                link=linked_url,
                published=clean_html(published_label),
                published_at=published_at,
                summary=shorten(full_summary),
                full_summary=full_summary,
            )
        )
        if limit is not None and len(items) >= limit:
            break

    return items


def deduplicate(items: list[NewsItem]) -> list[NewsItem]:
    seen: set[tuple[str, str]] = set()
    unique_items: list[NewsItem] = []

    for item in items:
        key = (item.title.lower(), item.link.lower())
        if key in seen:
            continue
        seen.add(key)
        unique_items.append(item)

    return unique_items


def nth_weekday_of_month(year: int, month: int, weekday: int, occurrence: int) -> dt.date:
    first_day = dt.date(year, month, 1)
    days_until_weekday = (weekday - first_day.weekday()) % 7
    first_match = first_day + dt.timedelta(days=days_until_weekday)
    return first_match + dt.timedelta(weeks=occurrence - 1)


def eastern_offset_for_local(local_dt: dt.datetime) -> tuple[dt.timedelta, str]:
    year = local_dt.year
    dst_start = dt.datetime.combine(
        nth_weekday_of_month(year, 3, 6, 2),
        dt.time(hour=2),
    )
    dst_end = dt.datetime.combine(
        nth_weekday_of_month(year, 11, 6, 1),
        dt.time(hour=2),
    )

    if dst_start <= local_dt < dst_end:
        return dt.timedelta(hours=-4), "EDT"
    return dt.timedelta(hours=-5), "EST"


def fallback_window_for_new_york(
    run_date: dt.date,
    anchor_hour: int,
    window_hours: int,
) -> tuple[dt.datetime, dt.datetime, str, str]:
    window_end_local = dt.datetime.combine(run_date, dt.time(hour=anchor_hour))
    window_start_local = window_end_local - dt.timedelta(hours=window_hours)

    end_offset, end_label = eastern_offset_for_local(window_end_local)
    start_offset, start_label = eastern_offset_for_local(window_start_local)

    window_end_utc = (window_end_local - end_offset).replace(tzinfo=dt.timezone.utc)
    window_start_utc = (window_start_local - start_offset).replace(tzinfo=dt.timezone.utc)
    return window_start_utc, window_end_utc, start_label, end_label


def format_window_display(window_dt: dt.datetime, label: str) -> str:
    offset_map = {
        "EDT": dt.timedelta(hours=-4),
        "EST": dt.timedelta(hours=-5),
    }
    offset = offset_map.get(label)
    if offset is None:
        return window_dt.strftime("%Y-%m-%d %I:%M %p %Z")

    local_dt = (window_dt + offset).replace(tzinfo=None)
    return f"{local_dt.strftime('%Y-%m-%d %I:%M %p')} {label}"


def get_report_window(
    run_date: dt.date,
    timezone_name: str,
    anchor_hour: int,
    window_hours: int,
) -> tuple[dt.datetime, dt.datetime, str, str]:
    try:
        report_tz = ZoneInfo(timezone_name)
        window_end = dt.datetime.combine(
            run_date,
            dt.time(hour=anchor_hour, minute=0, tzinfo=report_tz),
        )
        window_start = window_end - dt.timedelta(hours=window_hours)
        return (
            window_start.astimezone(dt.timezone.utc),
            window_end.astimezone(dt.timezone.utc),
            window_start.tzname() or timezone_name,
            window_end.tzname() or timezone_name,
        )
    except ZoneInfoNotFoundError:
        if timezone_name == "America/New_York":
            return fallback_window_for_new_york(run_date, anchor_hour, window_hours)
        raise


def filter_items_by_window(
    items: list[NewsItem],
    window_start: dt.datetime,
    window_end: dt.datetime,
) -> list[NewsItem]:
    filtered_items: list[NewsItem] = []

    for item in items:
        if item.published_at is None:
            continue

        published_utc = item.published_at.astimezone(dt.timezone.utc)
        if window_start <= published_utc < window_end:
            filtered_items.append(item)

    return filtered_items


def expand_sparse_window_if_needed(
    items: list[NewsItem],
    run_date: dt.date,
    timezone_name: str,
    anchor_hour: int,
    requested_window_hours: int,
    keywords: list[str],
) -> tuple[list[NewsItem], dt.datetime, dt.datetime, str, str]:
    candidate_hours = [requested_window_hours]
    for window_hours in ACTIVE_DOMAIN.sparse_window_hours:
        if window_hours not in candidate_hours:
            candidate_hours.append(window_hours)

    last_filtered: list[NewsItem] = []
    last_window = get_report_window(
        run_date=run_date,
        timezone_name=timezone_name,
        anchor_hour=anchor_hour,
        window_hours=requested_window_hours,
    )

    for window_hours in candidate_hours:
        window_start, window_end, window_start_label, window_end_label = get_report_window(
            run_date=run_date,
            timezone_name=timezone_name,
            anchor_hour=anchor_hour,
            window_hours=window_hours,
        )
        filtered_items = filter_items_by_window(items, window_start, window_end)
        filtered_items = filter_items_for_domain(filtered_items, keywords)
        last_filtered = filtered_items
        last_window = (window_start, window_end, window_start_label, window_end_label)
        if ACTIVE_DOMAIN.sparse_min_items <= 0 or len(filtered_items) >= ACTIVE_DOMAIN.sparse_min_items:
            return filtered_items, window_start, window_end, window_start_label, window_end_label

    return last_filtered, *last_window


def limit_total_items(items: list[NewsItem], total_limit: int) -> list[NewsItem]:
    if total_limit <= 0 or len(items) <= total_limit:
        return items

    sorted_items = sorted(
        items,
        key=lambda item: item.published_at or dt.datetime.min.replace(tzinfo=dt.timezone.utc),
        reverse=True,
    )
    return sorted_items[:total_limit]


def group_topic_matches(items: list[NewsItem], keywords: list[str]) -> dict[str, list[NewsItem]]:
    grouped_matches: dict[str, list[NewsItem]] = {}
    custom_topic_name = "Custom Keywords"

    for item in items:
        haystack = f"{item.title} {item.summary}".lower()
        matched_topics = get_matching_topics(item)
        ordered_topics = [topic for topic in HIGHLIGHT_TOPIC_PRIORITY if topic in matched_topics]

        selected_topics: list[str] = []
        if ordered_topics:
            selected_topics.append(ordered_topics[0])
            for topic in ordered_topics[1:]:
                if topic in SECONDARY_HIGHLIGHT_TOPICS and topic not in selected_topics:
                    selected_topics.append(topic)
                    break

        custom_keywords = [keyword for keyword in keywords if text_matches_keyword(haystack, keyword)]
        if custom_keywords and not selected_topics:
            selected_topics.append(custom_topic_name)

        for topic_name in selected_topics:
            grouped_matches.setdefault(topic_name, [])
            if item not in grouped_matches[topic_name]:
                grouped_matches[topic_name].append(item)

    if custom_topic_name in grouped_matches and not keywords:
        grouped_matches.pop(custom_topic_name, None)

    return grouped_matches


def count_by_source(items: list[NewsItem]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        counts[item.source] = counts.get(item.source, 0) + 1
    return counts


def get_matching_topics(item: NewsItem) -> list[str]:
    haystack = f"{item.title} {item.summary}".lower()
    matches: list[str] = []

    for topic_name, topic_keywords in TOPIC_KEYWORDS.items():
        if any(text_matches_keyword(haystack, keyword) for keyword in topic_keywords):
            matches.append(topic_name)

    return matches


def filter_items_for_domain(items: list[NewsItem], keywords: list[str]) -> list[NewsItem]:
    if not ACTIVE_DOMAIN.filter_to_topics:
        return items

    filtered_items: list[NewsItem] = []
    lowered_keywords = [keyword.lower() for keyword in keywords if keyword.strip()]
    anchor_keywords = [keyword.lower() for keyword in ACTIVE_DOMAIN.anchor_keywords if keyword.strip()]
    for item in items:
        haystack = " ".join([item.title, item.summary, item.full_summary]).lower()
        if anchor_keywords and not any(text_matches_keyword(haystack, keyword) for keyword in anchor_keywords):
            continue
        if get_matching_topics(item):
            filtered_items.append(item)
            continue
        if any(text_matches_keyword(haystack, keyword) for keyword in lowered_keywords):
            filtered_items.append(item)
    return filtered_items


def score_top_story(item: NewsItem) -> tuple[int, int]:
    matched_topics = get_matching_topics(item)
    priority_score = 0
    priority_rules = parse_topic_priority(get_env("TOP_STORY_PRIORITY"))

    for topic_name, weight in priority_rules:
        if topic_name in matched_topics:
            priority_score += weight

    # Favor stories that hit more than one high-value topic.
    topic_bonus = len(matched_topics) * 5
    return priority_score + topic_bonus, len(matched_topics)


def select_top_stories(items: list[NewsItem], limit: int = 5) -> list[NewsItem]:
    scored_items = [
        (score_top_story(item), index, item)
        for index, item in enumerate(items)
    ]
    scored_items.sort(key=lambda row: (row[0][0], row[0][1], -row[1]), reverse=True)
    selected_items = [item for _, _, item in scored_items[:limit]]

    for topic_name in ACTIVE_DOMAIN.always_include_topics:
        topic_items = [item for item in items if topic_name in get_matching_topics(item)]
        for item in topic_items:
            if item not in selected_items:
                selected_items.append(item)

    return selected_items if selected_items else items[:limit]


def generate_top_story_brief(item: NewsItem, model: str, api_key: str) -> str:
    prompt = (
        "You are writing an executive briefing for a cybersecurity news digest. "
        "Write exactly 3 short sentences. "
        "Sentence 1 must be a tight BLUF that explains the new development and the immediate impact. "
        "Sentence 2 must explain why the topic matters now to security teams or leaders. "
        "Sentence 3 must identify the main factors that will shape the issue going forward. "
        "Be specific, calm, concise, and professional. "
        "Use neutral business language. "
        "Do not use hype, slang, casual phrasing, opinions, or rhetorical language. "
        "Do not repeat the headline. "
        "Do not speculate beyond the provided text. "
        "Focus on operational risk, exposure, or strategic impact.\n\n"
        f"Source: {item.source}\n"
        f"Title: {item.title}\n"
        f"Published: {item.published}\n"
        f"Article text: {item.summary}\n"
        f"Link: {item.link}"
    )

    payload = {
        "model": model,
        "input": prompt,
    }
    request = urllib.request.Request(
        OPENAI_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=OPENAI_TIMEOUT_SECONDS) as response:
                response_json = json.loads(response.read().decode("utf-8"))
            break
        except TimeoutError as exc:
            if attempt == 1:
                raise RuntimeError("OpenAI top story request timed out after retrying once.") from exc
            time.sleep(OPENAI_RETRY_DELAY_SECONDS)
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace").strip()
            if exc.code == 401:
                raise RuntimeError("OpenAI rejected the API key while building a top story brief.") from exc
            if exc.code == 429 and "insufficient_quota" in error_body:
                raise RuntimeError("OpenAI API quota is exhausted while building top story briefs.") from exc
            raise RuntimeError(f"OpenAI top story request failed with HTTP {exc.code}: {error_body}") from exc

    return extract_response_text(response_json) or item.full_summary


def build_top_story_briefs(
    items: list[NewsItem],
    model: str,
    api_key: str,
) -> tuple[dict[str, str], list[str]]:
    briefs: dict[str, str] = {}
    failures: list[str] = []

    for item in items:
        try:
            briefs[item.link] = generate_top_story_brief(item, model=model, api_key=api_key)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, RuntimeError) as exc:
            failures.append(f"Top story brief failed for '{item.title}': {exc}")
            briefs[item.link] = item.full_summary
            if "quota is exhausted" in str(exc):
                failures.append("Stopped additional top story AI requests because the API quota is exhausted.")
                for remaining_item in items:
                    briefs.setdefault(remaining_item.link, remaining_item.full_summary)
                break

    return briefs, failures


def fallback_analyst_note(title: str, scope: str, summary: str, opening_paragraph: str = "") -> dict:
    return {
        "title": title,
        "scope": scope,
        "confidence": "Moderate",
        "bluf": summary,
        "opening_paragraph": opening_paragraph,
        "analysis_paragraphs": [
            "Current reporting indicates the issue is operationally relevant enough to merit closer tracking by enterprises, vendors, and service providers, even where some technical details remain unresolved. The immediate concern is not just the incident itself, but the burden it places on private-sector defenders to validate exposure and respond before the threat picture fully stabilizes.",
            "What will matter most in practice is how the underlying activity works against exposed technologies, operational dependencies, or sector-specific weaknesses. Additional reporting will likely clarify the enabling conditions, attacker tradecraft, or mitigation gaps that determine whether the issue remains narrow or becomes more systemic.",
            "In the near term, defenders should expect follow-on reporting, operational pressure to harden exposed systems, and a need to reassess whether current monitoring and patching assumptions are adequate. Organizations with internet-facing assets or concentration in affected sectors are likely to bear most of the immediate defensive burden.",
        ],
        "outlook": "Over the next 6 to 12 months, the issue is likely to remain relevant but become more legible as vendor response, public reporting, and defender adaptation improve the picture. The trend is more likely to stabilize into a clearer operational pattern than disappear quickly, especially if additional victims, exploit details, or sector impacts emerge.",
        "supporting_outlook_insights": [
            "Operational tempo will depend in part on whether additional exposed organizations or follow-on campaigns become public in the next reporting cycles. More reporting would sharpen both the scope of exposure and the urgency of defensive action across affected sectors.",
            "Vendor response speed, mitigation guidance, and patch adoption will shape how quickly the issue becomes manageable for defenders. Where vendors move slowly or guidance remains incomplete, enterprises will have to rely longer on compensating controls and monitoring.",
            "If adversaries adapt the same approach across related targets or technologies, the issue could evolve from a discrete incident into a broader campaign pattern. That would increase the burden on organizations that already struggle with asset visibility and patch prioritization.",
        ],
        "wildcards": [
            "Accelerant. Public proof-of-concept release, exploit reuse, or additional victim reporting could accelerate the issue faster than current reporting suggests. Any one of those developments would compress defensive timelines and increase the chance of copycat activity.",
            "Constraint. Strong vendor mitigations, better asset visibility, or coordinated disruption could constrain the trend before it scales further. Those factors would not remove the risk entirely, but they could materially reduce follow-on exploitation.",
        ],
        "mitigation_box": "Defenders should prioritize rapid exposure validation, patch and mitigation planning, and tighter monitoring for the affected technologies and access paths. Teams should also tighten coordination among security operations, vulnerability management, and vendor-facing functions so new reporting can be translated into containment and remediation quickly.",
    }


def generate_analyst_note(prompt: str, model: str, api_key: str) -> dict:
    payload = {
        "model": model,
        "input": prompt,
    }
    request = urllib.request.Request(
        OPENAI_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=OPENAI_TIMEOUT_SECONDS) as response:
                response_json = json.loads(response.read().decode("utf-8"))
            break
        except TimeoutError as exc:
            if attempt == 1:
                raise RuntimeError("OpenAI analyst note request timed out after retrying once.") from exc
            time.sleep(OPENAI_RETRY_DELAY_SECONDS)
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace").strip()
            if exc.code == 401:
                raise RuntimeError("OpenAI rejected the API key while building analyst notes.") from exc
            if exc.code == 429 and "insufficient_quota" in error_body:
                raise RuntimeError("OpenAI API quota is exhausted while building analyst notes.") from exc
            raise RuntimeError(f"OpenAI analyst note request failed with HTTP {exc.code}: {error_body}") from exc

    output_text = extract_response_text(response_json)
    if not output_text:
        raise RuntimeError("OpenAI returned an empty analyst note response.")
    return extract_json_object(output_text)


def build_story_note_prompt(item: NewsItem, brief: str) -> str:
    matched_topics = get_matching_topics(item)
    ransomware_guidance = ""
    if "Ransomware" in matched_topics:
        ransomware_guidance = (
            "Because this story involves ransomware, use the optional 'opening_paragraph' to provide a brief company or victim overview when the source material supports it. "
            "Keep that overview to 1-2 sentences and explain what the victim organization does, its scale or sector significance if it is stated or reasonably inferable from the source text, and why that profile affects the likely business impact of the compromise. "
            "Do not guess at revenue, headcount, or market position if the source does not support it. "
        )
    return (
        "You are producing an analyst note for a cyber security briefing. "
        "Return valid JSON only with these keys: "
        "title, scope, confidence, bluf, opening_paragraph, analysis_paragraphs, outlook, supporting_outlook_insights, wildcards, mitigation_box. "
        "Do not use markdown fences or any text outside the JSON object. "
        "The note must read like a cohesive analytic narrative modeled on an intelligence-style briefing note, not a checklist or template. "
        "Avoid visible slug-like labels inside the prose and do not repeat the same sentence in multiple fields. "
        "Keep the analysis concrete, judgment-driven, and written in polished professional prose. "
        "Avoid colons and semicolons in the prose. Prefer clean declarative sentences instead. "
        f"{ransomware_guidance}"
        "Confidence must be one of: Low, Moderate, High. "
        "The 'bluf' must be a tight 2-3 sentence lead paragraph that could stand alone in bold, delivering a clear analytic judgment about what is changing, why it matters now, and whether the trend is likely to accelerate, stabilize, fragment, scale, or be partially contained. "
        "The 'opening_paragraph' should usually be an empty string. Use it only if one short bridging paragraph is genuinely needed. "
        "The 'analysis_paragraphs' value must be a list of exactly 3 paragraphs. "
        "Paragraph 1 should explain what is newly observed or confirmed, with enough factual grounding to make the judgment credible. "
        "Paragraph 2 should explain the tradecraft, mechanism, or operational model in practice, including dependencies or enabling conditions where possible. "
        "Paragraph 3 should explain what materially changes for defenders or victims in the near term, with explicit reference to who bears the defensive burden. Avoid rigid time-box phrases such as 'in the next 0-90 days' unless the source material specifically justifies them. "
        "The 'outlook' must be a cohesive 2-3 sentence paragraph with a direct 6-12 month directional judgment and no rhetorical questions. It should read like a bold forecast paragraph, not a section header. Do not start every outlook with phrases like 'Over the next 6-12 months' or 'In the next year'; vary the lead naturally. "
        "The 'supporting_outlook_insights' value must be a list of exactly 3 strings. "
        "The 'wildcards' value must be a list of 2 strings. "
        "Each supporting insight bullet must be 2-3 sentences long, deepen the forecast, and focus on drivers, constraints, or second-order effects rather than restating the main narrative. All bullets are required. "
        "Each wildcard bullet must be 2-3 sentences long and begin with a one-word slug followed by a period, such as 'Accelerant.' or 'Constraint.' or 'Redirect.' Then identify plausible accelerants, constraints, or redirects to the trend. "
        "The 'mitigation_box' must be 2-3 sentences recommending practical mitigation measures in a calm executive tone. "
        "Keep the full note concise enough for an executive-facing daily brief. "
        "Avoid headline repetition, filler, casual phrasing, and generic language such as 'the issue remains active' unless the source material truly supports nothing more specific.\n\n"
        f"Title: {item.title}\n"
        f"Source: {item.source}\n"
        f"Published: {item.published}\n"
        f"Executive brief: {brief}\n"
        f"Article text: {item.full_summary}\n"
        f"Topics: {', '.join(matched_topics)}"
    )


def build_watchlist_note_prompt(watchlist_name: str, items: list[NewsItem]) -> str:
    source_text = "\n\n".join(
        f"- {item.title} | {item.source} | {item.published}\n  {item.full_summary}"
        for item in items[:5]
    )
    ransomware_guidance = ""
    if watchlist_name == "Ransomware":
        ransomware_context = build_ransomware_victim_context(items)
        ransomware_guidance = (
            "Because this is the ransomware watchlist, use the optional 'opening_paragraph' for a short victim overview paragraph. "
            "That paragraph should explain what kinds of companies or institutions were hit, what those victims do, and why their scale, sector role, or business function changes the likely operational impact. "
            "Stay grounded in the supplied source material and avoid unsupported specifics. "
            f"\nVictim context:\n{ransomware_context}\n"
        )
    return (
        "You are producing a watchlist-level analyst note for a cyber security briefing. "
        "Return valid JSON only with these keys: "
        "title, scope, confidence, bluf, opening_paragraph, analysis_paragraphs, outlook, supporting_outlook_insights, wildcards, mitigation_box. "
        "Do not use markdown fences or any text outside the JSON object. "
        "The note must follow the same structure and tone as a top-story analyst note so the briefing reads consistently across both sections. "
        "The note must read like a cohesive analytic narrative modeled on an intelligence-style briefing note, not a checklist or template. "
        "Avoid visible slug-like labels inside the prose and do not repeat the same sentence in multiple fields. "
        "Keep the analysis concrete, judgment-driven, and written in polished professional prose. "
        "Avoid colons and semicolons in the prose. Prefer clean declarative sentences instead. "
        f"{ransomware_guidance}"
        "Confidence must be one of: Low, Moderate, High. "
        "The 'bluf' must be a tight 2-3 sentence lead paragraph that could stand alone in bold, delivering a clear analytic judgment about what is changing, why it matters now, and whether the trend is likely to accelerate, stabilize, fragment, scale, or be partially contained. "
        "The 'opening_paragraph' should usually be an empty string. Use it only if one short bridging paragraph is genuinely needed. "
        "The 'analysis_paragraphs' value must be a list of exactly 3 paragraphs. "
        "Paragraph 1 should explain what is newly observed or confirmed across the watchlist, with enough factual grounding to make the judgment credible. "
        "Paragraph 2 should explain the tradecraft, mechanism, or operational model in practice, including dependencies or enabling conditions where possible. "
        "Paragraph 3 should explain what materially changes for defenders or exposed organizations in the near term, with explicit reference to who bears the defensive burden. Avoid rigid time-box phrases unless the source material specifically justifies them. "
        "The 'outlook' must be a cohesive 2-3 sentence paragraph with a direct 6-12 month directional judgment and no rhetorical questions. It should read like a bold forecast paragraph, not a section header. Do not start every outlook with phrases like 'Over the next 6-12 months' or 'In the next year'; vary the lead naturally. "
        "The 'supporting_outlook_insights' value must be a list of exactly 3 strings. "
        "The 'wildcards' value must be a list of 2 strings. "
        "Each supporting insight bullet must be 2-3 sentences long, deepen the forecast, and focus on drivers, constraints, or second-order effects rather than restating the main narrative. All bullets are required. "
        "Each wildcard bullet must be 2-3 sentences long and begin with a one-word slug followed by a period, such as 'Accelerant.' or 'Constraint.' or 'Redirect.' Then identify plausible accelerants, constraints, or redirects to the trend. "
        "The 'mitigation_box' must be 2-3 sentences recommending practical mitigation measures in a calm executive tone. "
        "Keep the full note concise enough for an executive-facing daily brief. "
        "Avoid headline repetition, filler, casual phrasing, and generic language.\n\n"
        f"Watchlist: {watchlist_name}\n"
        f"Supporting stories:\n{source_text}"
    )


def build_analyst_notes(
    top_stories: list[NewsItem],
    top_story_briefs: dict[str, str],
    topic_matches: dict[str, list[NewsItem]],
    model: str,
    api_key: str,
) -> tuple[dict, list[str]]:
    notes = {"top_stories": {}, "watchlists": {}}
    failures: list[str] = []

    for item in top_stories:
        fallback_opening = ""
        if "Ransomware" in get_matching_topics(item):
            fallback_opening = build_ransomware_victim_context([item]).removeprefix("- ").strip()
        try:
            notes["top_stories"][item.link] = generate_analyst_note(
                build_story_note_prompt(item, top_story_briefs.get(item.link, item.full_summary)),
                model=model,
                api_key=api_key,
            )
            notes["top_stories"][item.link] = normalize_analyst_note(
                notes["top_stories"][item.link],
                item.title,
                "Enterprise defense",
                top_story_briefs.get(item.link, item.full_summary),
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, RuntimeError, ValueError) as exc:
            failures.append(f"Analyst note failed for top story '{item.title}': {exc}")
            notes["top_stories"][item.link] = fallback_analyst_note(
                item.title,
                "Enterprise defense",
                top_story_briefs.get(item.link, item.full_summary),
                opening_paragraph=fallback_opening,
            )

    for watchlist_name in DEFAULT_ANALYST_WATCHLISTS:
        items = topic_matches.get(watchlist_name, [])
        if not items:
            continue
        try:
            notes["watchlists"][watchlist_name] = generate_analyst_note(
                build_watchlist_note_prompt(watchlist_name, items),
                model=model,
                api_key=api_key,
            )
            notes["watchlists"][watchlist_name] = normalize_analyst_note(
                notes["watchlists"][watchlist_name],
                f"{watchlist_name} Watchlist",
                watchlist_name,
                f"{watchlist_name} remains a live analytical concern in the current reporting window.",
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, RuntimeError, ValueError) as exc:
            failures.append(f"Analyst note failed for watchlist '{watchlist_name}': {exc}")
            fallback_opening = build_ransomware_victim_context(items) if watchlist_name == "Ransomware" else ""
            notes["watchlists"][watchlist_name] = fallback_analyst_note(
                f"{watchlist_name} Watchlist",
                watchlist_name,
                f"{watchlist_name} remains a live analytical concern in the current reporting window.",
                opening_paragraph=fallback_opening,
            )

    return notes, failures


def generate_ai_summary(item: NewsItem, model: str, api_key: str) -> str:
    prompt = (
        "You are summarizing a cybersecurity news article for a daily briefing. "
        "Write 2 short sentences in plain English for a beginner. "
        "Sentence 1: explain what happened. Sentence 2: explain why it matters. "
        "Do not use hype, do not invent details, and stay grounded in the article text.\n\n"
        f"Source: {item.source}\n"
        f"Title: {item.title}\n"
        f"Published: {item.published}\n"
        f"Article text: {item.summary}\n"
        f"Link: {item.link}"
    )

    payload = {
        "model": model,
        "input": prompt,
    }
    request = urllib.request.Request(
        OPENAI_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=OPENAI_TIMEOUT_SECONDS) as response:
                response_json = json.loads(response.read().decode("utf-8"))
            break
        except TimeoutError as exc:
            if attempt == 1:
                raise RuntimeError("OpenAI summary request timed out after retrying once.") from exc
            time.sleep(OPENAI_RETRY_DELAY_SECONDS)
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode("utf-8", errors="replace").strip()
            if exc.code == 401:
                raise RuntimeError(
                    "OpenAI rejected the API key (401 Unauthorized). "
                    "Check that OPENAI_API_KEY is correct, active, and copied fully."
                ) from exc
            if exc.code == 429 and "insufficient_quota" in error_body:
                raise RuntimeError(
                    "OpenAI API quota is exhausted (429 insufficient_quota). "
                    "Add billing or credits, then try again."
                ) from exc
            raise RuntimeError(f"OpenAI request failed with HTTP {exc.code}: {error_body}") from exc

    output_text = extract_response_text(response_json)
    if output_text:
        return output_text

    return item.full_summary


def enrich_with_ai(items: list[NewsItem], model: str, api_key: str) -> tuple[list[NewsItem], list[str], int]:
    enriched_items: list[NewsItem] = []
    failures: list[str] = []
    success_count = 0

    for item in items:
        try:
            enriched_summary = generate_ai_summary(item, model=model, api_key=api_key)
            if enriched_summary != item.summary:
                success_count += 1
            enriched_items.append(
                NewsItem(
                    source=item.source,
                    title=item.title,
                    link=item.link,
                    published=item.published,
                    published_at=item.published_at,
                    summary=enriched_summary,
                    full_summary=item.full_summary,
                )
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, RuntimeError) as exc:
            failures.append(f"AI summary failed for '{item.title}': {exc}")
            enriched_items.append(item)
            if "insufficient_quota" in str(exc) or "quota is exhausted" in str(exc):
                failures.append("Stopped additional AI requests because the API quota is exhausted.")
                remaining_items = items[len(enriched_items) :]
                enriched_items.extend(remaining_items)
                break

    return enriched_items, failures, success_count


def build_markdown(
    items: list[NewsItem],
    date_label: str,
    failures: list[str],
    used_ai: bool,
    keywords: list[str],
    topic_matches: dict[str, list[NewsItem]],
    top_story_briefs: dict[str, str],
    window_start: dt.datetime,
    window_end: dt.datetime,
    window_start_label: str,
    window_end_label: str,
) -> str:
    source_counts = count_by_source(items)
    top_stories = select_top_stories(items, limit=DEFAULT_TOP_STORY_COUNT)
    lines = [
        f"# {active_report_title(date_label)}",
        "",
        f"Collected {len(items)} articles from {len(FEEDS) + len(PAGE_SOURCES)} sources.",
        f"Summary mode: {'AI-generated' if used_ai else 'Basic feed summaries'}",
        f"Coverage window: {format_window_display(window_start, window_start_label)} to {format_window_display(window_end, window_end_label)}",
        "",
        "## Overview",
        "",
    ]

    for source, count in source_counts.items():
        lines.append(f"- {source}: {count} articles")

    lines.append("")

    if keywords:
        lines.append(f"Tracking keywords: {', '.join(keywords)}")
        lines.append("")

    if top_stories:
        lines.extend(["## Top Stories", ""])
        for item in top_stories:
            story_brief = top_story_briefs.get(item.link, item.full_summary)
            lines.append(f"- [{item.title}]({item.link})")
            lines.append(f"  Source: {item.source}")
            lines.append(f"  Published: {item.published}")
            lines.append(f"  Executive brief: {story_brief}")
            lines.append("")

    if topic_matches:
        lines.extend(["## Highlights", ""])
        for topic_name, topic_items in topic_matches.items():
            lines.append(f"### {topic_name}")
            lines.append("")
            for item in topic_items:
                lines.append(f"- [{item.title}]({item.link})")
                lines.append(f"  Source: {item.source}")
                lines.append(f"  Published: {item.published}")
                lines.append("")

    current_source = None
    for item in items:
        if item.source != current_source:
            current_source = item.source
            lines.extend([f"## {current_source}", ""])

        wrapped_summary = textwrap.fill(
            item.summary,
            width=100,
            initial_indent="  ",
            subsequent_indent="  ",
        )
        lines.append(f"- [{item.title}]({item.link})")
        lines.append(f"  Published: {item.published}")
        lines.append(wrapped_summary)
        lines.append("")

    if failures:
        lines.extend(["## Feed Errors", ""])
        for failure in failures:
            lines.append(f"- {failure}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def build_html_email(
    items: list[NewsItem],
    date_label: str,
    failures: list[str],
    used_ai: bool,
    keywords: list[str],
    topic_matches: dict[str, list[NewsItem]],
    top_story_briefs: dict[str, str],
    window_start: dt.datetime,
    window_end: dt.datetime,
    window_start_label: str,
    window_end_label: str,
) -> str:
    source_counts = count_by_source(items)
    top_stories = select_top_stories(items, limit=DEFAULT_TOP_STORY_COUNT)

    overview_html = "".join(
        f"<li><strong>{html.escape(source)}</strong>: {count} articles</li>"
        for source, count in source_counts.items()
    )
    top_stories_html = "".join(
        (
            "<div style=\"margin-bottom:16px;padding:14px 16px;border:1px solid #d7e3f4;border-radius:12px;"
            "background:#f8fbff;\">"
            f"<div style=\"font-size:16px;font-weight:700;margin-bottom:6px;\"><a href=\"{html.escape(item.link)}\" "
            f"style=\"color:#0f4c81;text-decoration:none;\">{html.escape(item.title)}</a></div>"
            f"<div style=\"font-size:13px;color:#4b5563;margin-bottom:8px;\">{html.escape(item.source)} | "
            f"{html.escape(item.published)}</div>"
            f"<div style=\"font-size:14px;line-height:1.5;color:#1f2937;\">"
            f"{html.escape(top_story_briefs.get(item.link, item.full_summary))}</div>"
            "</div>"
        )
        for item in top_stories
    )

    highlights_sections: list[str] = []
    for topic_name, topic_items in topic_matches.items():
        topic_html = "".join(
            (
                "<li style=\"margin-bottom:10px;\">"
                f"<a href=\"{html.escape(item.link)}\" style=\"color:#0f4c81;text-decoration:none;\">"
                f"{html.escape(item.title)}</a><br>"
                f"<span style=\"color:#4b5563;font-size:13px;\">{html.escape(item.source)} | "
                f"{html.escape(item.published)}</span>"
                "</li>"
            )
            for item in topic_items
        )
        highlights_sections.append(
            f"<h3 style=\"margin:18px 0 10px;color:#0f172a;\">{html.escape(topic_name)}</h3>"
            f"<ul style=\"padding-left:20px;margin:0;\">{topic_html}</ul>"
        )

    failures_html = ""
    if failures:
        failure_items = "".join(f"<li>{html.escape(failure)}</li>" for failure in failures)
        failures_html = (
            "<h2 style=\"margin:28px 0 12px;color:#991b1b;\">Feed Errors</h2>"
            f"<ul style=\"padding-left:20px;color:#7f1d1d;\">{failure_items}</ul>"
        )

    keywords_html = ""
    if keywords:
        badges = "".join(
            f"<span style=\"display:inline-block;background:#e6f0fb;color:#0f4c81;border-radius:999px;"
            f"padding:6px 10px;margin:4px 6px 0 0;font-size:12px;\">{html.escape(keyword)}</span>"
            for keyword in keywords
        )
        keywords_html = (
            "<div style=\"margin:18px 0 6px;\">"
            "<div style=\"font-size:13px;font-weight:700;color:#334155;margin-bottom:6px;\">Tracking keywords</div>"
            f"{badges}</div>"
        )

    return (
        "<html><body style=\"margin:0;padding:0;background:#eef4fb;font-family:Segoe UI,Arial,sans-serif;color:#0f172a;\">"
        "<div style=\"max-width:760px;margin:0 auto;padding:24px 16px;\">"
        "<div style=\"background:#ffffff;border-radius:20px;padding:28px;box-shadow:0 10px 30px rgba(15,76,129,0.08);\">"
        f"<div style=\"font-size:28px;font-weight:800;color:#0f4c81;margin-bottom:8px;\">{html.escape(active_report_title())}</div>"
        f"<div style=\"font-size:14px;color:#475569;margin-bottom:18px;\">{html.escape(date_label)} | "
        f"{len(items)} articles | {'AI-generated summaries' if used_ai else 'Basic feed summaries'}</div>"
        f"<div style=\"font-size:13px;color:#475569;margin-bottom:18px;\">Coverage window: "
        f"{html.escape(format_window_display(window_start, window_start_label))} to "
        f"{html.escape(format_window_display(window_end, window_end_label))}</div>"
        "<h2 style=\"margin:0 0 12px;color:#0f172a;\">Overview</h2>"
        f"<ul style=\"padding-left:20px;margin-top:0;\">{overview_html}</ul>"
        f"{keywords_html}"
        "<h2 style=\"margin:28px 0 12px;color:#0f172a;\">Top Stories</h2>"
        f"{top_stories_html}"
        "<h2 style=\"margin:28px 0 12px;color:#0f172a;\">Highlights</h2>"
        f"{''.join(highlights_sections) if highlights_sections else '<p>No keyword matches today.</p>'}"
        f"{failures_html}"
        "<div style=\"margin-top:28px;padding-top:16px;border-top:1px solid #e5e7eb;font-size:12px;color:#64748b;\">"
        "A Markdown copy of this report is attached."
        "</div></div></div></body></html>"
    )


def send_email(subject: str, markdown: str, html_body: str, attachment_path: Path) -> None:
    smtp_host = get_env("SMTP_HOST")
    smtp_port = get_env("SMTP_PORT") or "587"
    smtp_username = get_env("SMTP_USERNAME")
    smtp_password = get_env("SMTP_PASSWORD")
    email_from = get_env("EMAIL_FROM") or smtp_username
    email_to = split_recipients(get_env("EMAIL_TO"))
    email_cc = split_recipients(get_env("EMAIL_CC"))
    email_bcc = split_recipients(get_env("EMAIL_BCC"))

    missing = [
        name
        for name, value in {
            "SMTP_HOST": smtp_host,
            "SMTP_USERNAME": smtp_username,
            "SMTP_PASSWORD": smtp_password,
            "EMAIL_TO": email_to,
        }.items()
        if not value
    ]
    if missing:
        raise RuntimeError(
            "Email sending is enabled, but these environment variables are missing: "
            + ", ".join(missing)
        )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = email_from
    message["To"] = ", ".join(email_to)
    if email_cc:
        message["Cc"] = ", ".join(email_cc)
    message.set_content(
        f"Your {active_cadence_label().lower()} {ACTIVE_DOMAIN.label} summary is attached.\n\n"
        "A plain-text copy is included below.\n\n"
        + markdown
    )
    message.add_alternative(html_body, subtype="html")

    message.add_attachment(
        attachment_path.read_text(encoding="utf-8"),
        subtype="markdown",
        filename=attachment_path.name,
    )

    with smtplib.SMTP(smtp_host, int(smtp_port), timeout=30) as server:
        server.starttls()
        server.login(smtp_username, smtp_password)
        server.send_message(message, to_addrs=email_to + email_cc + email_bcc)


def describe_recipients() -> str:
    email_to = split_recipients(get_env("EMAIL_TO"))
    email_cc = split_recipients(get_env("EMAIL_CC"))
    email_bcc = split_recipients(get_env("EMAIL_BCC"))

    parts: list[str] = []
    if email_to:
        parts.append("TO=" + ", ".join(email_to))
    if email_cc:
        parts.append("CC=" + ", ".join(email_cc))
    if email_bcc:
        parts.append("BCC=" + ", ".join(email_bcc))
    return " | ".join(parts) if parts else "No recipients configured"


def save_summary(markdown: str, output_dir: Path, run_date: dt.date) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"{run_date.isoformat()}.md"
    output_path.write_text(markdown, encoding="utf-8")
    return output_path


def collect_news(limit: int, aiid_snapshot: Path | None = None) -> tuple[list[NewsItem], list[str]]:
    all_items: list[NewsItem] = []
    failures: list[str] = []

    for source, url in FEEDS.items():
        try:
            xml_bytes = fetch_feed_xml(url)
            all_items.extend(parse_feed(source, xml_bytes, limit))
        except (urllib.error.URLError, TimeoutError, ET.ParseError) as exc:
            failures.append(f"{source}: {exc}")

    for source, url in PAGE_SOURCES.items():
        try:
            html_bytes = fetch_url(url, extra_headers={"Referer": url})
            page_items = parse_page_source(source, html_bytes, limit)
            if not page_items:
                failures.append(f"{source}: No items were parsed from the page source.")
            all_items.extend(page_items)
        except (urllib.error.URLError, TimeoutError) as exc:
            failures.append(f"{source}: {exc}")

    if ACTIVE_DOMAIN.dataset_mode == "aiid_snapshot" and aiid_snapshot is not None:
        try:
            if not aiid_snapshot.exists():
                failures.append(f"AI Incident Database Snapshot: File not found at {aiid_snapshot}")
            else:
                all_items.extend(parse_aiid_snapshot(aiid_snapshot, limit))
        except (tarfile.TarError, OSError, UnicodeDecodeError, csv.Error) as exc:
            failures.append(f"AI Incident Database Snapshot: {exc}")

    return deduplicate(all_items), failures


def main() -> int:
    load_env_file()
    parser = argparse.ArgumentParser(
        description="Fetch domain-specific news from configured sources and write a daily Markdown summary."
    )
    parser.add_argument(
        "--domain",
        default=CTI_DOMAIN.slug,
        choices=sorted(DOMAIN_CONFIGS.keys()),
        help="Domain to collect and summarize. Default: cti.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=MAX_ITEMS_PER_FEED,
        help="Maximum number of articles to collect from each feed.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Folder where the daily Markdown summary will be saved. Defaults to the selected domain output directory.",
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Use OpenAI to generate better summaries. Requires OPENAI_API_KEY.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_OPENAI_MODEL,
        help="OpenAI model to use with --ai. Default: gpt-5-mini.",
    )
    parser.add_argument(
        "--keywords",
        default=None,
        help="Comma-separated keywords to highlight in the report. Defaults to the selected domain keyword set.",
    )
    parser.add_argument(
        "--email",
        action="store_true",
        help="Email the summary using SMTP settings from environment variables.",
    )
    parser.add_argument(
        "--window-hours",
        type=int,
        default=None,
        help="Number of hours to include in the report window. Defaults to the selected domain cadence.",
    )
    parser.add_argument(
        "--anchor-hour",
        type=int,
        default=DEFAULT_ANCHOR_HOUR,
        help="Local hour when the daily reporting window ends. Default: 6.",
    )
    parser.add_argument(
        "--report-timezone",
        default=DEFAULT_REPORT_TIMEZONE,
        help="IANA timezone for the report window. Default: America/New_York.",
    )
    parser.add_argument(
        "--total-limit",
        type=int,
        default=DEFAULT_TOTAL_ENTRY_COUNT,
        help="Maximum number of total stories to keep after time filtering. Default: 20.",
    )
    parser.add_argument(
        "--aiid-snapshot",
        type=Path,
        default=None,
        help="Optional path to an AI Incident Database snapshot archive (.tar.bz2) for AI Risk dataset ingestion.",
    )
    args = parser.parse_args()
    domain = configure_domain(args.domain)
    output_dir = args.output_dir or domain.output_dir
    window_hours = args.window_hours if args.window_hours is not None else domain.default_window_hours

    run_date = dt.date.today()
    items, failures = collect_news(limit=args.limit, aiid_snapshot=args.aiid_snapshot)
    window_start, window_end, window_start_label, window_end_label = get_report_window(
        run_date=run_date,
        timezone_name=args.report_timezone,
        anchor_hour=args.anchor_hour,
        window_hours=window_hours,
    )
    keyword_value = args.keywords if args.keywords is not None else ",".join(domain.default_keywords)
    keywords = [keyword.strip() for keyword in keyword_value.split(",") if keyword.strip()]
    items, window_start, window_end, window_start_label, window_end_label = expand_sparse_window_if_needed(
        items,
        run_date=run_date,
        timezone_name=args.report_timezone,
        anchor_hour=args.anchor_hour,
        requested_window_hours=window_hours,
        keywords=keywords,
    )
    items = limit_total_items(items, args.total_limit)
    used_ai = False

    if args.ai:
        api_key = get_openai_api_key()
        if not api_key:
            failures.append("AI summaries were requested, but OPENAI_API_KEY is not set.")
        elif items:
            items, ai_failures, ai_success_count = enrich_with_ai(items, model=args.model, api_key=api_key)
            failures.extend(ai_failures)
            used_ai = ai_success_count > 0

    topic_matches = group_topic_matches(items, keywords)
    top_stories = select_top_stories(items, limit=DEFAULT_TOP_STORY_COUNT)
    top_story_briefs: dict[str, str] = {item.link: item.full_summary for item in top_stories}
    analyst_notes: dict = {"top_stories": {}, "watchlists": {}}
    api_key = get_openai_api_key()
    if api_key and top_stories:
        top_story_briefs, top_story_failures = build_top_story_briefs(
            top_stories,
            model=args.model,
            api_key=api_key,
        )
        failures.extend(top_story_failures)
        analyst_notes, analyst_note_failures = build_analyst_notes(
            top_stories,
            top_story_briefs,
            topic_matches,
            model=args.model,
            api_key=api_key,
        )
        failures.extend(analyst_note_failures)

    markdown = build_markdown(
        items,
        run_date.isoformat(),
        failures,
        used_ai=used_ai,
        keywords=keywords,
        topic_matches=topic_matches,
        top_story_briefs=top_story_briefs,
        window_start=window_start,
        window_end=window_end,
        window_start_label=window_start_label,
        window_end_label=window_end_label,
    )
    html_email = build_html_email(
        items,
        run_date.isoformat(),
        failures,
        used_ai=used_ai,
        keywords=keywords,
        topic_matches=topic_matches,
        top_story_briefs=top_story_briefs,
        window_start=window_start,
        window_end=window_end,
        window_start_label=window_start_label,
        window_end_label=window_end_label,
    )
    output_path = save_summary(markdown, output_dir, run_date)
    json_payload = build_json_payload(
        run_date=run_date,
        items=items,
        failures=failures,
        used_ai=used_ai,
        keywords=keywords,
        topic_matches=topic_matches,
        top_story_briefs=top_story_briefs,
        analyst_notes=analyst_notes,
        window_start=window_start,
        window_end=window_end,
        window_start_label=window_start_label,
        window_end_label=window_end_label,
    )
    json_output_path = save_json_report(json_payload, DEFAULT_JSON_DIR, run_date)
    run_log_lines = [
        f"Run date: {run_date.isoformat()}",
        f"Domain: {domain.slug} ({domain.label})",
        f"Summary file: {output_path.resolve()}",
        f"JSON file: {json_output_path.resolve()}",
        f"Collected articles: {len(items)}",
        f"Configured sources: {len(FEEDS) + len(PAGE_SOURCES)}",
        f"Requested window hours: {window_hours}",
        f"AIID snapshot: {args.aiid_snapshot if args.aiid_snapshot else 'None'}",
        f"Total story limit: {args.total_limit}",
        f"Summary mode: {'AI-generated' if used_ai else 'Basic feed summaries'}",
        f"Coverage window UTC: {window_start.isoformat()} to {window_end.isoformat()}",
        f"Coverage labels: {window_start_label} to {window_end_label}",
        f"Tracked keywords: {', '.join(keywords)}",
    ]

    if args.email:
        try:
            send_email(
                subject=active_report_title(run_date.isoformat()),
                markdown=markdown,
                html_body=html_email,
                attachment_path=output_path,
            )
            print("Sent summary email successfully.")
            run_log_lines.append("Email: sent successfully")
            run_log_lines.append("Recipients: " + describe_recipients())
        except RuntimeError as exc:
            failures.append(str(exc))
            run_log_lines.append(f"Email error: {exc}")
        except smtplib.SMTPException as exc:
            failures.append(f"Email sending failed: {exc}")
            run_log_lines.append(f"Email error: {exc}")
        if failures:
            output_path = save_summary(
                build_markdown(
                    items,
                    run_date.isoformat(),
                    failures,
                    used_ai=used_ai,
                    keywords=keywords,
                    topic_matches=topic_matches,
                    top_story_briefs=top_story_briefs,
                    window_start=window_start,
                    window_end=window_end,
                    window_start_label=window_start_label,
                    window_end_label=window_end_label,
                ),
                output_dir,
                run_date,
            )

    if failures:
        run_log_lines.append("Failures:")
        run_log_lines.extend(failures)
    else:
        run_log_lines.append("Failures: none")

    log_path = write_run_log(run_date, run_log_lines)

    print(f"Saved {domain.label} summary to {output_path.resolve()}")
    print(f"Saved JSON report to {json_output_path.resolve()}")
    print(f"Saved run log to {log_path.resolve()}")
    if failures:
        print("Some feeds could not be read. Check the 'Feed Errors' section in the output file.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
