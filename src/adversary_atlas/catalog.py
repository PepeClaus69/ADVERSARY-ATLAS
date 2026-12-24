"""Versioned, portable security-tool catalog serialization."""
from __future__ import annotations
import json
from pathlib import Path
from .models import SecurityTool
SCHEMA_VERSION=1

def export_catalog(records:list[SecurityTool],path:str|Path)->None:
    payload={"schema":"adversary-atlas.tool-catalog","schema_version":SCHEMA_VERSION,"tools":[x.to_dict() for x in records]}
    Path(path).write_text(json.dumps(payload,indent=2,sort_keys=True)+"\n",encoding="utf-8")

def import_catalog(path:str|Path)->list[SecurityTool]:
    try: payload=json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc: raise ValueError(f"Could not read catalog: {exc}") from exc
    if not isinstance(payload,dict) or payload.get("schema")!="adversary-atlas.tool-catalog": raise ValueError("Not an ADVERSARY-ATLAS tool catalog")
    if payload.get("schema_version")!=SCHEMA_VERSION: raise ValueError(f"Unsupported catalog schema version: {payload.get('schema_version')}")
    tools=payload.get("tools")
    if not isinstance(tools,list): raise ValueError("Catalog tools must be an array")
    return [SecurityTool.from_dict(item) for item in tools]
