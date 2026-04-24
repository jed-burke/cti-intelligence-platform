from __future__ import annotations

import json
import re
from pathlib import Path

from scraper import build_story_enrichment


SUMMARY_DIR = Path("summaries")
DATA_DIR = Path("data")


def extract_section(markdown: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, markdown, flags=re.MULTILINE | re.DOTALL)
    return match.group(1).strip() if match else ""


def extract_title(markdown: str) -> str:
    match = re.search(r"^# (.+)$", markdown, flags=re.MULTILINE)
    return match.group(1).strip() if match else "Cyber Security News Summary"


def parse_story_blocks(section: str) -> list[dict]:
    stories: list[dict] = []
    current: dict | None = None

    for raw_line in section.splitlines():
        line = raw_line.rstrip()
        if line.startswith("- ["):
            if current:
                stories.append(current)
            match = re.match(r"- \[(.+?)\]\((.+?)\)", line)
            if not match:
                continue
            current = {
                "title": match.group(1),
                "link": match.group(2),
                "source": "",
                "published": "",
                "summary": "",
                "full_summary": "",
                "topics": [],
            }
        elif current and line.strip().startswith("Source:"):
            current["source"] = line.split(":", 1)[1].strip()
        elif current and line.strip().startswith("Published:"):
            current["published"] = line.split(":", 1)[1].strip()
        elif current and line.strip():
            summary_prefixes = ("Executive brief:", "Why it matters:")
            stripped = line.strip()
            for prefix in summary_prefixes:
                if stripped.startswith(prefix):
                    stripped = stripped.split(":", 1)[1].strip()
                    break
            current["summary"] = f"{current['summary']} {stripped}".strip()
            current["full_summary"] = current["summary"]

    if current:
        stories.append(current)

    return stories


def parse_watchlists(section: str) -> dict[str, list[dict]]:
    watchlists: dict[str, list[dict]] = {}
    parts = re.split(r"^### (.+)$", section, flags=re.MULTILINE)
    if len(parts) < 3:
        return watchlists

    for index in range(1, len(parts), 2):
        name = parts[index].strip()
        content = parts[index + 1].strip()
        stories = parse_story_blocks(content)
        for story in stories:
            story["topics"] = [name]
        watchlists[name] = stories

    return watchlists


def parse_overview(section: str) -> dict[str, int]:
    overview: dict[str, int] = {}
    for line in section.splitlines():
        match = re.match(r"- (.+?): (\d+) articles", line.strip())
        if match:
            overview[match.group(1)] = int(match.group(2))
    return overview


def build_json_from_markdown(path: Path) -> dict:
    markdown = path.read_text(encoding="utf-8")
    title = extract_title(markdown)
    date_match = re.search(r"(\d{4}-\d{2}-\d{2})", title)
    date_label = date_match.group(1) if date_match else path.stem

    metadata_lines = [line.strip() for line in markdown.splitlines()[1:6] if line.strip()]
    coverage_line = next((line for line in metadata_lines if line.startswith("Coverage window:")), "")
    summary_mode_line = next((line for line in metadata_lines if line.startswith("Summary mode:")), "")
    keyword_line = next((line for line in markdown.splitlines() if line.startswith("Tracking keywords:")), "")

    top_stories = parse_story_blocks(extract_section(markdown, "Top Stories"))
    watchlists = parse_watchlists(extract_section(markdown, "Highlights"))
    all_stories: list[dict] = []

    for feed_name in ["The Hacker News", "Krebs on Security", "BleepingComputer", "The Record", "Dark Reading", "Help Net Security", "Microsoft Security Blog", "SecurityWeek", "Google Threat Intelligence"]:
        feed_section = extract_section(markdown, feed_name)
        if not feed_section:
            continue
        stories = parse_story_blocks(feed_section)
        for story in stories:
            story["topics"] = []
        all_stories.extend(stories)

    failures = [line[2:].strip() for line in extract_section(markdown, "Feed Errors").splitlines() if line.startswith("- ")]
    keywords = [item.strip() for item in keyword_line.replace("Tracking keywords:", "").split(",") if item.strip()]

    return {
        "title": title,
        "date": date_label,
        "summary_mode": summary_mode_line.replace("Summary mode:", "").strip() if summary_mode_line else "",
        "coverage_window": {
            "start_utc": "",
            "end_utc": "",
            "start_display": coverage_line.replace("Coverage window:", "").strip().split(" to ")[0] if coverage_line else "",
            "end_display": coverage_line.replace("Coverage window:", "").strip().split(" to ")[1] if " to " in coverage_line else "",
        },
        "keywords": keywords,
        "overview": parse_overview(extract_section(markdown, "Overview")),
        "top_stories": [{**story, **build_story_enrichment(story_to_item(story))} for story in top_stories],
        "watchlists": {
            name: [{**story, **build_story_enrichment(story_to_item(story))} for story in stories]
            for name, stories in watchlists.items()
        },
        "stories": [{**story, **build_story_enrichment(story_to_item(story))} for story in all_stories],
        "failures": failures,
    }


def story_to_item(story: dict):
    from scraper import NewsItem

    summary = story.get("summary", "") or story.get("full_summary", "")
    return NewsItem(
        source=story.get("source", ""),
        title=story.get("title", ""),
        link=story.get("link", ""),
        published=story.get("published", ""),
        published_at=None,
        summary=summary,
        full_summary=story.get("full_summary", summary) or summary,
    )


def main() -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    for markdown_path in sorted(SUMMARY_DIR.glob("*.md")):
        json_payload = build_json_from_markdown(markdown_path)
        output_path = DATA_DIR / f"{markdown_path.stem}.json"
        output_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")
        print(f"Backfilled {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
