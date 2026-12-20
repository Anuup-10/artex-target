"""Core data types for the self-defending lab website."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Event:
    """One normalised observation from the site or the port sentinel."""

    ts: float
    source: str          # "http" | "port" | "auth"
    src_ip: str
    kind: str            # "http" | "port" | "login"
    method: str = ""
    path: str = ""
    query: str = ""
    status: int = 0
    ua: str = ""
    body: str = ""
    port: int = 0
    detail: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """One detection result from a rule."""

    rule: str
    ts: float
    severity: int
    actor: str
    summary: str
    techniques: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    layer: str = ""            # signature | behavioural
    key: str = ""              # dedupe key within a rule
    related: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    """A correlated cluster of findings for one source, with response state."""

    incident_id: str
    actor: str
    start: float
    end: float
    score: int
    severity: str
    rules: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    emailed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
