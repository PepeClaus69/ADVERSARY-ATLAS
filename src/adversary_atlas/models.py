"""Validated domain models for defensive intelligence records."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_http_url(value: str | None, field_name: str) -> None:
    if not value:
        return
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{field_name} must be an absolute http(s) URL")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} contains an invalid port") from exc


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
        validate_http_url(self.reference, "Evidence reference")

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
        return cls(
            value=data["value"],
            kind=data["kind"],
            evidence=[Evidence(**item) for item in data.get("evidence", [])],
            tags=data.get("tags", []),
            first_seen=data.get("first_seen", utc_now()),
            last_seen=data.get("last_seen", utc_now()),
            context=data.get("context", ""),
        )


@dataclass(slots=True)
class SecurityTool:
    """A documented security tool/framework; metadata is not an endorsement."""

    name: str
    category: str
    description: str
    source: str
    license: str = "Unknown"
    website: str | None = None
    capabilities: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)
    defensive_uses: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    confidence: str = "unknown"
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        for field_name in ("name", "category", "description", "source", "license"):
            if not getattr(self, field_name).strip():
                raise ValueError(f"Tool {field_name} must not be empty")
        validate_http_url(self.website, "Tool website")
        if self.confidence not in {"low", "medium", "high", "unknown"}:
            raise ValueError("confidence must be low, medium, high, or unknown")
        for field_name in ("capabilities", "risks", "defensive_uses", "tags"):
            values = {value.strip() for value in getattr(self, field_name) if value.strip()}
            setattr(self, field_name, sorted(values, key=str.casefold))
        self.tags = [tag.lower() for tag in self.tags]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityTool:
        if not isinstance(data, dict):
            raise ValueError("Tool record must be a JSON object")
        allowed = {
            "name", "category", "description", "source", "license", "website",
            "capabilities", "risks", "defensive_uses", "tags", "confidence",
            "created_at", "updated_at",
        }
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(f"Unknown tool fields: {', '.join(sorted(unknown))}")
        return cls(**data)
