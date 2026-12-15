"""Core data types. Everything is a plain dataclass that serialises to JSON."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")
# A finding never claims a confirmed attack on its own: a human confirms that.
CLASSIFICATIONS = ("anomaly", "suspicious", "misconfiguration", "vulnerability", "integrity")


def stable_id(*parts: str, prefix: str = "") -> str:
    return prefix + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:12]


@dataclass
class Evidence:
    source: str  # e.g. "auth.log", "proc", "fim"
    data: dict
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = stable_id(self.source, json.dumps(self.data, sort_keys=True, default=str), prefix="ev-")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: float
    classification: str
    entity: dict  # the thing it is about: {"ip": ...} / {"path": ...} / {"pid": ...}
    evidence: list[Evidence]
    attack: list[str] = field(default_factory=list)  # MITRE ATT&CK technique ids
    id: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES or self.classification not in CLASSIFICATIONS or not 0 <= self.confidence <= 1:
            raise ValueError(f"invalid finding fields: {self.severity}/{self.classification}/{self.confidence}")
        if not self.id:
            self.id = stable_id(self.rule_id, json.dumps(self.entity, sort_keys=True), prefix="f-")

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict) -> Finding:
        d = dict(d)
        d["evidence"] = [Evidence(**e) for e in d["evidence"]]
        return Finding(**d)
