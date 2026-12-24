"""Validated, serializable domain models for defensive intelligence records."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(slots=True)
class Evidence:
    source: str
    collected_at: str = field(default_factory=utc_now)
    reference: str | None = None
    confidence: str = "unknown"
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.source.strip():
            raise ValueError("Evidence source must not be empty")
        if self.confidence not in {"low", "medium", "high", "unknown"}:
            raise ValueError("confidence must be low, medium, high, or unknown")
        if self.reference:
            parsed = urlparse(self.reference)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("Evidence reference must be an absolute http(s) URL")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Indicator:
    value: str
    kind: str
    evidence: list[Evidence] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)
    context: str = ""

    def __post_init__(self) -> None:
        self.value = self.value.strip()
        if not self.value:
            raise ValueError("Indicator value must not be empty")
        if self.kind not in {"ipv4", "domain", "url", "sha256", "email"}:
            raise ValueError(f"Unsupported indicator kind: {self.kind}")
        self.tags = sorted({tag.strip().lower() for tag in self.tags if tag.strip()})

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind,
            "evidence": [item.to_dict() for item in self.evidence],
            "tags": self.tags,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "context": self.context,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Indicator:
        allowed = {"value", "kind", "evidence", "tags", "first_seen", "last_seen", "context"}
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(f"Unknown indicator fields: {', '.join(sorted(unknown))}")
        evidence = [Evidence(**item) for item in data.get("evidence", [])]
        return cls(
            value=data["value"], kind=data["kind"], evidence=evidence,
            tags=data.get("tags", []), first_seen=data.get("first_seen", utc_now()),
            last_seen=data.get("last_seen", utc_now()), context=data.get("context", ""),
        )
