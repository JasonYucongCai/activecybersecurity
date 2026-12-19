#!/usr/bin/env python3
"""OWASP Vulnerable Web Applications Directory (VWAD) resource helper.

Loads the resource registry captured from https://vwad.owasp.org/?as=
(https://vwad.owasp.org/data/collection.json) plus the openly hosted
vulnerable websites listed in owasp.txt, and provides search/filter and
markdown export helpers.

Run directly for a CLI:

    python owasp_resources.py list --collection offline
    python owasp_resources.py search juice
    python owasp_resources.py collections
    python owasp_resources.py hosted
    python owasp_resources.py markdown
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable

DATA_FILE = Path(__file__).resolve().with_name("owasp_resources.json")
VWAD_URL = "https://vwad.owasp.org/?as="


def load_registry(path: str | Path | None = None) -> dict[str, Any]:
    """Load the resource registry JSON."""
    target = Path(path) if path else DATA_FILE
    return json.loads(target.read_text(encoding="utf-8"))


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return " ".join(_text(item) for item in value)
    return str(value)


def search_resources(
    registry: dict[str, Any],
    query: str | None = None,
    collection: str | None = None,
    technology: str | None = None,
    category: str | None = None,
    include_hosted: bool = False,
) -> list[dict[str, Any]]:
    """Return registry entries matching the given free-text and facet filters."""
    query_l = (query or "").strip().lower()
    collection_l = (collection or "").strip().lower()
    technology_l = (technology or "").strip().lower()
    category_l = (category or "").strip().lower()
    results: list[dict[str, Any]] = []
    for entry in registry.get("resources", []):
        collections = [str(item).lower() for item in entry.get("collections", [])]
        technologies = [str(item).lower() for item in entry.get("technologies", [])]
        categories = [str(item).lower() for item in entry.get("categories", [])]
        if collection_l and collection_l not in collections:
            continue
        if technology_l and technology_l not in technologies:
            continue
        if category_l and category_l not in categories:
            continue
        if query_l:
            haystack = " ".join(
                _text(entry.get(field))
                for field in ("name", "slug", "url", "description", "notes", "author", "badge", "technologies", "collections", "categories")
            ).lower()
            if query_l not in haystack:
                continue
        results.append(entry)
    if include_hosted:
        for hosted in registry.get("hosted_websites", []):
            if collection_l and collection_l not in ("hosted", "online"):
                continue
            if technology_l or category_l:
                continue
            if query_l:
                haystack = _text(hosted.get("name")) + " " + _text(hosted.get("url")) + " " + _text(hosted.get("description"))
                if query_l not in haystack.lower():
                    continue
            results.append({**hosted, "collections": ["hosted"], "technologies": [], "categories": [], "hosted": True})
    return results


def collection_counts(registry: dict[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in registry.get("resources", []):
        for collection in entry.get("collections", []):
            counts[collection] = counts.get(collection, 0) + 1
    counts["hosted"] = len(registry.get("hosted_websites", []))
    counts["total"] = len(registry.get("resources", []))
    return dict(sorted(counts.items()))


def technology_list(registry: dict[str, Any]) -> list[str]:
    technologies = {str(item) for entry in registry.get("resources", []) for item in entry.get("technologies", [])}
    return sorted(technologies, key=str.lower)


def to_markdown(registry: dict[str, Any]) -> str:
    source = registry.get("source", {})
    counts = collection_counts(registry)
    lines: list[str] = []
    lines.append("# OWASP Vulnerable Web Applications Directory (VWAD) Resources")
    lines.append("")
    lines.append(f"Source: [{source.get('title', 'OWASP VWAD')}]({source.get('url', VWAD_URL)})")
    lines.append(f"Data: `{source.get('collection_url', 'https://vwad.owasp.org/data/collection.json')}` (fetched {source.get('fetched_at', 'n/a')})")
    lines.append("")
    lines.append(f"- Registry apps: **{counts.get('total', 0)}**")
    lines.append(f"- Hosted practice websites: **{counts.get('hosted', 0)}**")
    lines.append("- Collections: " + ", ".join(f"{key} ({value})" for key, value in counts.items() if key != "total"))
    lines.append("")
    lines.append("## Openly hosted vulnerable websites")
    lines.append("")
    lines.append("| Website | URL | Description |")
    lines.append("| --- | --- | --- |")
    for hosted in registry.get("hosted_websites", []):
        description = _text(hosted.get("description")).replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {hosted.get('name', '')} | [{hosted.get('url', '')}]({hosted.get('url', '')}) | {description} |")
    lines.append("")
    lines.append("## Vulnerable applications and labs")
    lines.append("")
    lines.append("| # | Name | Collections | Technologies | Stars | URL |")
    lines.append("| ---: | --- | --- | --- | ---: | --- |")
    for entry in registry.get("resources", []):
        name = _text(entry.get("name")).replace("|", "\\|")
        url = _text(entry.get("url"))
        collections = ", ".join(entry.get("collections", []))
        technologies = ", ".join(entry.get("technologies", [])[:4])
        if len(entry.get("technologies", [])) > 4:
            technologies += ", ..."
        stars = entry.get("stars")
        stars_text = "" if stars is None else str(stars)
        lines.append(f"| {entry.get('position', '')} | [{name}]({url}) | {collections} | {technologies} | {stars_text} | `{url}` |")
    lines.append("")
    return "\n".join(lines)


def _print_table(entries: Iterable[dict[str, Any]]) -> None:
    entries = list(entries)
    for entry in entries:
        collections = ",".join(entry.get("collections", []))
        print(f"{entry.get('name', ''):<42} [{collections:<18}] {entry.get('url', '')}")
    print(f"Total: {len(entries)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", default=str(DATA_FILE), help="Path to owasp_resources.json")
    sub = parser.add_subparsers(dest="command", required=True)

    list_parser = sub.add_parser("list", help="List resources")
    list_parser.add_argument("--collection")
    list_parser.add_argument("--technology")
    list_parser.add_argument("--category")
    list_parser.add_argument("--search")
    list_parser.add_argument("--include-hosted", action="store_true")
    list_parser.add_argument("--json", action="store_true")

    search_parser = sub.add_parser("search", help="Search resources")
    search_parser.add_argument("query", nargs="?", default="")
    search_parser.add_argument("--collection")
    search_parser.add_argument("--technology")
    search_parser.add_argument("--json", action="store_true")

    sub.add_parser("collections", help="Show collection counts")
    sub.add_parser("technologies", help="List technologies")
    hosted_parser = sub.add_parser("hosted", help="List openly hosted vulnerable websites")
    hosted_parser.add_argument("--json", action="store_true")

    md_parser = sub.add_parser("markdown", help="Render the registry as markdown")
    md_parser.add_argument("--output", help="Write markdown to a file instead of stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    registry = load_registry(args.data)
    if args.command == "list":
        entries = search_resources(
            registry,
            query=args.search,
            collection=args.collection,
            technology=args.technology,
            category=args.category,
            include_hosted=args.include_hosted,
        )
        if args.json:
            print(json.dumps(entries, indent=2, ensure_ascii=False))
        else:
            _print_table(entries)
        return 0
    if args.command == "search":
        entries = search_resources(registry, query=args.query, collection=args.collection, technology=args.technology, include_hosted=True)
        if args.json:
            print(json.dumps(entries, indent=2, ensure_ascii=False))
        else:
            _print_table(entries)
        return 0
    if args.command == "collections":
        for key, value in collection_counts(registry).items():
            print(f"{key:<12} {value}")
        return 0
    if args.command == "technologies":
        print("\n".join(technology_list(registry)))
        return 0
    if args.command == "hosted":
        hosted = registry.get("hosted_websites", [])
        if args.json:
            print(json.dumps(hosted, indent=2, ensure_ascii=False))
        else:
            for item in hosted:
                print(f"{item.get('name', ''):<38} {item.get('url', '')}")
        return 0
    if args.command == "markdown":
        text = to_markdown(registry)
        if args.output:
            Path(args.output).write_text(text + "\n", encoding="utf-8", newline="\n")
            print(f"Wrote {args.output}")
        else:
            print(text)
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
