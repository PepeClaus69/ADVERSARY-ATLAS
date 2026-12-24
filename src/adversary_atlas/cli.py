"""Command-line interface for indicators and defensive security-tool cataloging."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .catalog import export_catalog, import_catalog
from .indicators import classify
from .models import Evidence, Indicator, SecurityTool, utc_now
from .scoring import score_indicator
from .store import load_indicators, save_indicators
from .tool_store import load_tools, save_tools


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atlas",
        description="Evidence-first defensive intelligence toolkit",
    )
    parser.add_argument("--db", default="atlas.jsonl", help="IOC JSONL database")
    parser.add_argument(
        "--tools-db",
        default="atlas-tools.jsonl",
        help="Tool catalog JSONL database",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    add = commands.add_parser("add", help="Add an indicator")
    add.add_argument("value")
    add.add_argument("--source", required=True)
    add.add_argument("--reference")
    add.add_argument(
        "--confidence",
        choices=["low", "medium", "high", "unknown"],
        default="unknown",
    )
    add.add_argument("--tag", action="append", default=[])
    add.add_argument("--context", default="")
    commands.add_parser("list", help="List indicators")

    export = commands.add_parser("export", help="Export indicators")
    export.add_argument("--output", required=True)

    tool = commands.add_parser("tool", help="Manage the security-tool catalog")
    tool_commands = tool.add_subparsers(dest="tool_command", required=True)

    tool_add = tool_commands.add_parser("add", help="Add a tool/framework")
    tool_add.add_argument("name")
    tool_add.add_argument("--category", required=True)
    tool_add.add_argument("--description", required=True)
    tool_add.add_argument("--source", required=True)
    tool_add.add_argument("--license", default="Unknown")
    tool_add.add_argument("--website")
    tool_add.add_argument("--capability", action="append", default=[])
    tool_add.add_argument("--risk", action="append", default=[])
    tool_add.add_argument("--defensive-use", action="append", default=[])
    tool_add.add_argument("--tag", action="append", default=[])
    tool_add.add_argument(
        "--confidence",
        choices=["low", "medium", "high", "unknown"],
        default="unknown",
    )
    tool_commands.add_parser("list", help="List catalog entries")

    tool_export = tool_commands.add_parser("export", help="Export versioned catalog")
    tool_export.add_argument("--output", required=True)

    tool_import = tool_commands.add_parser("import", help="Validate and import catalog")
    tool_import.add_argument("--input", required=True)
    return parser


def _run_tool_command(args: argparse.Namespace) -> int:
    records = load_tools(args.tools_db)
    if args.tool_command == "add":
        entry = SecurityTool(
            name=args.name,
            category=args.category,
            description=args.description,
            source=args.source,
            license=args.license,
            website=args.website,
            capabilities=args.capability,
            risks=args.risk,
            defensive_uses=args.defensive_use,
            tags=args.tag,
            confidence=args.confidence,
        )
        if any(item.name.casefold() == entry.name.casefold() for item in records):
            raise ValueError(f"Tool '{entry.name}' already exists; duplicate was not written")
        records.append(entry)
        save_tools(args.tools_db, records)
        print(json.dumps({"status": "saved", "tool": entry.to_dict()}, indent=2))
    elif args.tool_command == "list":
        for item in records:
            print(json.dumps(item.to_dict(), sort_keys=True))
    elif args.tool_command == "export":
        export_catalog(records, args.output)
        print(f"Exported {len(records)} tool(s) to {args.output}")
    else:
        imported = import_catalog(args.input)
        existing = {item.name.casefold() for item in records}
        duplicates = [item.name for item in imported if item.name.casefold() in existing]
        if duplicates:
            raise ValueError(
                "Import contains existing tool names: " + ", ".join(duplicates)
            )
        save_tools(args.tools_db, records + imported)
        print(f"Imported {len(imported)} tool(s) from {args.input}")
    return 0


def _run_indicator_command(args: argparse.Namespace) -> int:
    records = load_indicators(args.db)
    if args.command == "add":
        kind, value = classify(args.value)
        evidence = Evidence(
            args.source,
            reference=args.reference,
            confidence=args.confidence,
        )
        record = Indicator(value, kind, [evidence], args.tag, context=args.context)
        existing = next(
            (item for item in records if item.kind == kind and item.value == value),
            None,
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
        print(
            json.dumps(
                {
                    "status": "saved",
                    "indicator": record.to_dict(),
                    "assessment": score_indicator(record).to_dict(),
                },
                indent=2,
            )
        )
    elif args.command == "list":
        for item in records:
            print(
                json.dumps(
                    {
                        "indicator": item.to_dict(),
                        "assessment": score_indicator(item).to_dict(),
                    },
                    sort_keys=True,
                )
            )
    else:
        payload = json.dumps([item.to_dict() for item in records], indent=2) + "\n"
        Path(args.output).write_text(payload, encoding="utf-8")
        print(f"Exported {len(records)} indicator(s) to {args.output}")
    return 0


def main() -> int:
    args = _parser().parse_args()
    try:
        if args.command == "tool":
            return _run_tool_command(args)
        return _run_indicator_command(args)
    except (OSError, ValueError) as exc:
        print(f"atlas: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
