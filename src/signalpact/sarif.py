"""SARIF 2.1.0 output for signalpact.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from typing import Any

from . import __version__
from .model import ScanResult
from .rules import RULES

_SEVERITY_TO_LEVEL = {
    "error": "error",
    "warning": "warning",
    "note": "note",
}


def to_sarif(result: ScanResult) -> dict[str, Any]:
    rules = []
    seen: set[str] = set()
    for finding in result.findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        rule = RULES.get(finding.rule_id)
        rules.append(
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": rule.title if rule else finding.rule_id},
                "fullDescription": {"text": rule.description if rule else finding.help},
                "defaultConfiguration": {
                    "level": _SEVERITY_TO_LEVEL.get(finding.severity, "warning")
                },
                "helpUri": "https://github.com/yazilimbaysoz-svg/baysoz-signalpact/blob/main/docs/ARCHITECTURE.md#rules",
                "properties": {
                    "maintainer": "Baysöz Labs <baysozlabs@proton.me>",
                },
            }
        )
    # include all rules for stable tool metadata when no findings
    if not rules:
        for rid, rule in RULES.items():
            rules.append(
                {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": rule.title},
                    "fullDescription": {"text": rule.description},
                    "defaultConfiguration": {
                        "level": _SEVERITY_TO_LEVEL.get(rule.severity, "warning")
                    },
                    "helpUri": (
                        "https://github.com/yazilimbaysoz-svg/baysoz-signalpact"
                        "/blob/main/docs/ARCHITECTURE.md#rules"
                    ),
                    "properties": {"maintainer": "Baysöz Labs <baysozlabs@proton.me>"},
                }
            )

    results = []
    for finding in result.findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SEVERITY_TO_LEVEL.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
                "properties": {
                    "group": finding.group,
                    "name": finding.name,
                    "maintainer": "Baysöz Labs <baysozlabs@proton.me>",
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-signalpact",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-signalpact",
                        "organization": "Baysöz Labs",
                        "semanticVersion": __version__,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "vendor": "Baysöz Labs",
                            "contact": "baysozlabs@proton.me",
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
