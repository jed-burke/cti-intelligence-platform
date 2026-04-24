from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from scraper import NewsItem, build_story_enrichment, parse_aiid_snapshot


DEFAULT_SNAPSHOT_ARCHIVE_DIR = Path("data") / "ai-risk" / "aiid_snapshots"


def parse_snapshot_date_from_name(path: Path) -> str:
    match = re.search(r"(\d{8})(\d{6})", path.name)
    if not match:
        return path.stem
    raw_date = match.group(1)
    return f"{raw_date[:4]}-{raw_date[4:6]}-{raw_date[6:8]}"


def parse_snapshot_timestamp_from_name(path: Path) -> tuple[str, str]:
    match = re.search(r"(\d{8})(\d{6})", path.name)
    if not match:
        return (path.stem, "000000")
    return (match.group(1), match.group(2))


def select_canonical_archives(archives: list[Path]) -> tuple[list[Path], list[tuple[str, Path, Path]]]:
    canonical_by_date: dict[str, Path] = {}
    skipped: list[tuple[str, Path, Path]] = []

    for archive_path in sorted(archives):
        snapshot_date = parse_snapshot_date_from_name(archive_path)
        existing = canonical_by_date.get(snapshot_date)
        if existing is None:
            canonical_by_date[snapshot_date] = archive_path
            continue

        existing_stamp = parse_snapshot_timestamp_from_name(existing)
        candidate_stamp = parse_snapshot_timestamp_from_name(archive_path)
        if candidate_stamp >= existing_stamp:
            skipped.append((snapshot_date, existing, archive_path))
            canonical_by_date[snapshot_date] = archive_path
        else:
            skipped.append((snapshot_date, archive_path, existing))

    ordered = [canonical_by_date[key] for key in sorted(canonical_by_date)]
    return ordered, skipped


def news_item_to_story(item: NewsItem) -> dict:
    return {
        "title": item.title,
        "link": item.link,
        "source": item.source,
        "published": item.published,
        "summary": item.summary,
        "full_summary": item.full_summary,
        "topics": ["AI Incidents"],
        **build_story_enrichment(item),
    }


def build_snapshot_payload(snapshot_path: Path) -> dict:
    items = parse_aiid_snapshot(snapshot_path, limit=None)
    snapshot_date = parse_snapshot_date_from_name(snapshot_path)
    stories = [news_item_to_story(item) for item in items]

    return {
        "snapshot_file": str(snapshot_path),
        "snapshot_date": snapshot_date,
        "title": f"AI Incident Database Snapshot - {snapshot_date}",
        "incident_count": len(stories),
        "stories": stories,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Backfill AI Incident Database snapshot archives into JSON.")
    parser.add_argument(
        "source_path",
        type=Path,
        help="Folder containing AIID snapshot archives (*.tar.bz2), or a single snapshot archive.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_SNAPSHOT_ARCHIVE_DIR,
        help="Folder where normalized snapshot JSON files will be written.",
    )
    args = parser.parse_args()

    source_path = args.source_path
    output_dir = args.output_dir

    if not source_path.exists():
        print(f"Source path not found: {source_path}")
        return 1

    if source_path.is_file():
        archives = [source_path] if source_path.name.endswith(".tar.bz2") else []
    else:
        archives = sorted(source_path.glob("*.tar.bz2"))
    if not archives:
        print(f"No snapshot archives found in {source_path}")
        return 1

    archives, skipped = select_canonical_archives(archives)

    output_dir.mkdir(parents=True, exist_ok=True)

    for snapshot_date, skipped_path, kept_path in skipped:
        if skipped_path == kept_path:
            continue
        print(
            f"Duplicate snapshot date {snapshot_date}: keeping {kept_path.name}, skipping {skipped_path.name}"
        )

    for archive_path in archives:
        payload = build_snapshot_payload(archive_path)
        output_path = output_dir / f"{payload['snapshot_date']}.json"
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Backfilled {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
