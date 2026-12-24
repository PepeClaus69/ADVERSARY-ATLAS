"""Command-line interface for importing, reviewing, and exporting indicators."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .indicators import classify
from .models import Evidence, Indicator, utc_now
from .scoring import score_indicator
from .store import load_indicators, save_indicators


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atlas", description="Evidence-first defensive intelligence toolkit"
    )
    parser.add_argument(
        "--db", default="atlas.jsonl", help="Local JSONL database (default: atlas.jsonl)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    add = commands.add_parser("add", help="Add an indicator")
    add.add_argument("value")
    add.add_argument("--source", required=True, help="Evidence source label")
    add.add_argument("--reference", help="Optional public http(s) source URL")
    add.add_argument(
        "--confidence", choices=["low", "medium", "high", "unknown"], default="unknown"
    )
    add.add_argument("--tag", action="append", default=[])
    add.add_argument("--context", default="")
    commands.add_parser("list", help="List stored indicators")
    export = commands.add_parser("export", help="Export records as JSON")
    export.add_argument("--output", required=True)
    return parser


def main() -> int:
    args = _parser().parse_args()
    try:
        records = load_indicators(args.db)
        if args.command == "add":
            kind, canonical = classify(args.value)
            evidence = Evidence(args.source, reference=args.reference, confidence=args.confidence)
            record = Indicator(canonical, kind, [evidence], args.tag, context=args.context)
            existing = next(
                (item for item in records if item.kind == kind and item.value == canonical), None
            )
            if existing:
                existing.evidence.append(evidence)
                existing.last_seen = utc_now()
                existing.tags = sorted(set(existing.tags) | set(record.tags))
                if args.context:
                    existing.context = args.context
                record = existing
            else:
                records.append(record)
            save_indicators(args.db, records)
            print(json.dumps({
                "status": "saved",
                "indicator": record.to_dict(),
                "assessment": score_indicator(record).to_dict(),
            }, indent=2))
        elif args.command == "list":
            for item in records:
                print(json.dumps({
                    "indicator": item.to_dict(),
                    "assessment": score_indicator(item).to_dict(),
                }, sort_keys=True))
        elif args.command == "export":
            payload = json.dumps([r.to_dict() for r in records], indent=2) + "\n"
            Path(args.output).write_text(payload, encoding="utf-8")
            print(f"Exported {len(records)} indicator(s) to {args.output}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"atlas: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
