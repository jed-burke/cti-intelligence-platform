from __future__ import annotations

import argparse
import json
from pathlib import Path

from scraper import (
    DEFAULT_JSON_DIR,
    DEFAULT_OPENAI_MODEL,
    NewsItem,
    build_story_enrichment,
    build_story_note_prompt,
    build_watchlist_note_prompt,
    generate_analyst_note,
    get_openai_api_key,
    normalize_analyst_note,
)


def story_to_item(story: dict) -> NewsItem:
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


def refresh_report(path: Path, model: str, use_ai: bool) -> tuple[bool, str]:
    report = json.loads(path.read_text(encoding="utf-8"))
    analyst_notes = report.get("analyst_notes", {})
    top_story_notes = analyst_notes.get("top_stories", {})
    watchlist_notes = analyst_notes.get("watchlists", {})
    refreshed_top_story_notes: dict[str, dict] = {}
    refreshed_watchlist_notes: dict[str, dict] = {}

    api_key = get_openai_api_key() if use_ai else ""

    refreshed_story_lookup: dict[str, dict] = {}
    for story in report.get("stories", []):
        item = story_to_item(story)
        refreshed_story = dict(story)
        refreshed_story.update(build_story_enrichment(item))
        refreshed_story_lookup[item.link] = refreshed_story

    refreshed_top_stories: list[dict] = []
    for story in report.get("top_stories", []):
        item = story_to_item(story)
        refreshed_story = dict(story)
        refreshed_story.update(build_story_enrichment(item))
        refreshed_top_stories.append(refreshed_story)

    refreshed_watchlists: dict[str, list[dict]] = {}
    for watchlist_name, stories in report.get("watchlists", {}).items():
        refreshed_watchlists[watchlist_name] = []
        for story in stories:
            item = story_to_item(story)
            refreshed_story = dict(story)
            refreshed_story.update(build_story_enrichment(item))
            refreshed_watchlists[watchlist_name].append(refreshed_story)

    for story in refreshed_top_stories:
        item = story_to_item(story)
        existing_note = top_story_notes.get(item.link, {})

        if api_key:
            try:
                note = generate_analyst_note(
                    build_story_note_prompt(item, story.get("summary", item.full_summary)),
                    model=model,
                    api_key=api_key,
                )
            except Exception:
                note = existing_note
        else:
            note = existing_note

        refreshed_top_story_notes[item.link] = normalize_analyst_note(
            note,
            item.title,
            "Enterprise defense",
            story.get("summary", item.full_summary),
        )

    for watchlist_name, stories in refreshed_watchlists.items():
        items = [story_to_item(story) for story in stories]
        existing_note = watchlist_notes.get(watchlist_name, {})

        if api_key and items:
            try:
                note = generate_analyst_note(
                    build_watchlist_note_prompt(watchlist_name, items),
                    model=model,
                    api_key=api_key,
                )
            except Exception:
                note = existing_note
        else:
            note = existing_note

        refreshed_watchlist_notes[watchlist_name] = normalize_analyst_note(
            note,
            f"{watchlist_name} Watchlist",
            watchlist_name,
            f"{watchlist_name} remains a live analytical concern in the current reporting window.",
        )

    report["analyst_notes"] = {
        "top_stories": refreshed_top_story_notes,
        "watchlists": refreshed_watchlist_notes,
    }
    report["stories"] = list(refreshed_story_lookup.values())
    report["top_stories"] = refreshed_top_stories
    report["watchlists"] = refreshed_watchlists
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    mode = "regenerated + enriched" if api_key else "normalized + enriched"
    return True, f"{path.name}: {mode}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Refresh historical analyst notes in JSON reports.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_JSON_DIR)
    parser.add_argument("--model", default=DEFAULT_OPENAI_MODEL)
    parser.add_argument(
        "--normalize-only",
        action="store_true",
        help="Do not call OpenAI; just normalize existing notes into the current structure.",
    )
    args = parser.parse_args()

    data_dir = args.data_dir
    if not data_dir.exists():
        print(f"No data directory found at {data_dir}")
        return 1

    for path in sorted(data_dir.glob("*.json")):
        _, message = refresh_report(path, model=args.model, use_ai=not args.normalize_only)
        print(message)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
