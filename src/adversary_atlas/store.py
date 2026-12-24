"""Local JSONL persistence with atomic replacement and input validation."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from .models import Indicator


def load_indicators(path: str | Path) -> list[Indicator]:
    target = Path(path)
    if not target.exists():
        return []
    records: list[Indicator] = []
    with target.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
                if not isinstance(payload, dict):
                    raise ValueError("record must be a JSON object")
                records.append(Indicator.from_dict(payload))
            except (json.JSONDecodeError, TypeError, KeyError, ValueError) as exc:
                raise ValueError(f"Invalid record at {target}:{line_number}: {exc}") from exc
    return records


def save_indicators(path: str | Path, records: list[Indicator]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            for record in records:
                stream.write(json.dumps(record.to_dict(), sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
