from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    title: str
    description: str
    severity: Severity
    weight: float
    action: str


@dataclass
class Finding:
    rule_id: str
    category: str
    title: str
    description: str
    severity: Severity
    weight: float
    action: str
    evidence: str
    location: str
    contribution: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "weight": self.weight,
            "action": self.action,
            "evidence": self.evidence,
            "location": self.location,
            "contribution": self.contribution,
        }


class Collector:
    def __init__(self, rules: dict[str, Rule]):
        self.rules = rules
        self._findings: list[Finding] = []

    def hit(self, rule_id: str, location: str, evidence: str, detail: str = "") -> None:
        rule = self.rules.get(rule_id)
        if rule is None:
            return
        value = detail or evidence or location
        if any(f.rule_id == rule_id and f.evidence == value and f.location == location for f in self._findings):
            return
        self._findings.append(
            Finding(
                rule_id=rule.id,
                category=rule.category,
                title=rule.title,
                description=rule.description,
                severity=rule.severity,
                weight=rule.weight,
                action=rule.action,
                evidence=value,
                location=location,
            )
        )

    def findings(self) -> list[Finding]:
        return self._findings
