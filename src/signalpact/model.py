"""Data models for signalpact findings.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"error": 3, "warning": 2, "note": 1}


@dataclass(frozen=True, slots=True)
class Finding:
    """A deterministic rule finding."""

    rule_id: str
    severity: str
    message: str
    file: str
    line: int = 1
    group: str = ""
    name: str = ""
    help: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "group": self.group,
            "name": self.name,
            "help": self.help,
        }


@dataclass(slots=True)
class ScanResult:
    """Aggregate scan result."""

    files_checked: int = 0
    groups_checked: int = 0
    alerts_checked: int = 0
    records_checked: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def errors(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warnings(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def notes(self) -> int:
        return sum(1 for f in self.findings if f.severity == "note")

    @property
    def ok(self) -> bool:
        return self.errors == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "files_checked": self.files_checked,
            "groups_checked": self.groups_checked,
            "alerts_checked": self.alerts_checked,
            "records_checked": self.records_checked,
            "summary": {
                "errors": self.errors,
                "warnings": self.warnings,
                "notes": self.notes,
                "total": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
