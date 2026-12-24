"""CLI for IOC evidence and defensive security-tool cataloging."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
from .catalog import export_catalog, import_catalog
from .indicators import classify
from .models import Evidence,Indicator,SecurityTool,utc_now
from .scoring import score_indicator
from .store import load_indicators,save_indicators
from .tool_store import load_tools,save_tools

def _parser():
    parser=argparse.ArgumentParser(prog="atlas",description="Evidence-first defensive intelligence toolkit")
    parser.add_argument("--db",default="atlas.jsonl",help="IOC JSONL database")
    parser.add_argument("--tools-db",default="atlas-tools.jsonl",help="Tool catalog JSONL database")
    commands=parser.add_subparsers(dest="command",required=True)
    add=commands.add_parser("add",help="Add an indicator"); add.add_argument("value"); add.add_argument("--source",required=True); add.add_argument("--reference"); add.add_argument("--confidence",choices=["low","medium","high","unknown"],default="unknown"); add.add_argument("--tag",action="append",default=[]); add.add_argument("--context",default="")
    commands.add_parser("list",help="List indicators")
    exp=commands.add_parser("export",help="Export indicators"); exp.add_argument("--output",required=True)
    tool=commands.add_parser("tool",help="Manage the security-tool catalog")
    subs=tool.add_subparsers(dest="tool_command",required=True)
    ta=subs.add_parser("add",help="Add a tool/framework"); ta.add_argument("name"); ta.add_argument("--category",required=True); ta.add_argument("--description",required=True); ta.add_argument("--source",required=True); ta.add_argument("--license",default="Unknown"); ta.add_argument("--website"); ta.add_argument("--capability",action="append",default=[]); ta.add_argument("--risk",action="append",default=[]); ta.add_argument("--defensive-use",action="append",default=[]); ta.add_argument("--tag",action="append",default=[]); ta.add_argument("--confidence",choices=["low","medium","high","unknown"],default="unknown")
    subs.add_parser("list",help="List catalog entries")
    te=subs.add_parser("export",help="Export versioned catalog"); te.add_argument("--output",required=True)
    ti=subs.add_parser("import",help="Validate and import a versioned catalog"); ti.add_argument("--input",required=True)
    return parser

def main():
    args=_parser().parse_args()
    try:
        if args.command=="tool":
            records=load_tools(args.tools_db)
            if args.tool_command=="add":
                entry=SecurityTool(name=args.name,category=args.category,description=args.description,source=args.source,license=args.license,website=args.website,capabilities=args.capability,risks=args.risk,defensive_uses=args.defensive_use,tags=args.tag,confidence=args.confidence)
                if any(x.name.casefold()==entry.name.casefold() for x in records): raise ValueError(f"Tool '{entry.name}' already exists; duplicate was not written")
                records.append(entry); save_tools(args.tools_db,records)
                print(json.dumps({"status":"saved","tool":entry.to_dict()},indent=2))
            elif args.tool_command=="list":
                for item in records: print(json.dumps(item.to_dict(),sort_keys=True))
            elif args.tool_command=="export":
                export_catalog(records,args.output); print(f"Exported {len(records)} tool(s) to {args.output}")
            else:
                imported=import_catalog(args.input)
                existing={x.name.casefold() for x in records}
                duplicates=[x.name for x in imported if x.name.casefold() in existing]
                if duplicates: raise ValueError("Import contains existing tool names: " + ", ".join(duplicates))
                save_tools(args.tools_db,records+imported)
                print(f"Imported {len(imported)} tool(s) from {args.input}")
            return 0
        records=load_indicators(args.db)
        if args.command=="add":
            kind,value=classify(args.value); evidence=Evidence(args.source,reference=args.reference,confidence=args.confidence); record=Indicator(value,kind,[evidence],args.tag,context=args.context)
            existing=next((x for x in records if x.kind==kind and x.value==value),None)
            if existing:
                existing.evidence.append(evidence); existing.last_seen=utc_now(); existing.tags=sorted(set(existing.tags)|set(record.tags))
                if args.context: existing.context=args.context
                record=existing
            else: records.append(record)
            save_indicators(args.db,records); print(json.dumps({"status":"saved","indicator":record.to_dict(),"assessment":score_indicator(record).to_dict()},indent=2))
        elif args.command=="list":
            for item in records: print(json.dumps({"indicator":item.to_dict(),"assessment":score_indicator(item).to_dict()},sort_keys=True))
        else:
            Path(args.output).write_text(json.dumps([x.to_dict() for x in records],indent=2)+"\n",encoding="utf-8"); print(f"Exported {len(records)} indicator(s) to {args.output}")
        return 0
    except (OSError,ValueError) as exc:
        print(f"atlas: error: {exc}",file=sys.stderr); return 2

if __name__=="__main__": raise SystemExit(main())
