"""Data models shared across the scanner."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Dict, Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity '{value}' (choose one of: {valid})")

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Rule:
    """Static description of a check."""

    id: str
    title: str
    severity: Severity
    category: str  # OWASP MASVS v2 area, e.g. MASVS-NETWORK
    cwe: str
    description: str
    remediation: str


@dataclass
class Hit:
    """Raw match produced by a rule module, before it becomes a Finding."""

    rule_id: str
    line: int
    message: Optional[str] = None
    severity: Optional[Severity] = None
    snippet: Optional[str] = None


@dataclass
class Finding:
    """A reported issue in a specific file."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    file: str
    line: int
    snippet: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "category": self.category,
            "cwe": self.cwe,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "message": self.message,
            "remediation": self.remediation,
        }
