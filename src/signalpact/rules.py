"""Rule definitions for signalpact.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RuleDef:
    rule_id: str
    severity: str
    title: str
    description: str


RULES: dict[str, RuleDef] = {
    "SP001": RuleDef(
        "SP001",
        "error",
        "Invalid or missing rule group name",
        "Each Prometheus rule group must have a non-empty 'name'.",
    ),
    "SP002": RuleDef(
        "SP002",
        "error",
        "Rule entry is not a mapping",
        "Each rule in a group must be a YAML mapping with alert/record fields.",
    ),
    "SP003": RuleDef(
        "SP003",
        "error",
        "Alert missing required expr",
        "Alert rules must define a non-empty 'expr'.",
    ),
    "SP004": RuleDef(
        "SP004",
        "error",
        "Recording rule missing required expr",
        "Recording rules must define a non-empty 'expr'.",
    ),
    "SP005": RuleDef(
        "SP005",
        "error",
        "Invalid duration field",
        "'for'/'keep_firing_for' must be a valid Prometheus duration (e.g. 5m, 1h30m).",
    ),
    "SP006": RuleDef(
        "SP006",
        "warning",
        "Alert missing severity label",
        "Alerts should define labels.severity for routing and escalation.",
    ),
    "SP007": RuleDef(
        "SP007",
        "warning",
        "Alert missing runbook annotation",
        "Alerts should define annotations.runbook_url (or runbook) for responder guidance.",
    ),
    "SP008": RuleDef(
        "SP008",
        "warning",
        "Alert missing summary/description annotation",
        "Alerts should define annotations.summary and/or annotations.description.",
    ),
    "SP009": RuleDef(
        "SP009",
        "error",
        "Duplicate alert name within group",
        "Alert names must be unique within a rule group.",
    ),
    "SP010": RuleDef(
        "SP010",
        "error",
        "Duplicate recording rule name within group",
        "Recording rule names must be unique within a rule group.",
    ),
    "SP011": RuleDef(
        "SP011",
        "warning",
        "Recording rule name does not follow level:metric:operations convention",
        "Recording rules should follow Prometheus naming convention 'level:metric:operations'.",
    ),
    "SP012": RuleDef(
        "SP012",
        "warning",
        "Alert expression uses fragile rate window",
        "rate/irate windows should usually be >= 2x scrape interval (heuristic: < 2m).",
    ),
    "SP013": RuleDef(
        "SP013",
        "warning",
        "Alert expression uses irate()",
        "irate() is spiky for alerting; prefer rate() for most alert rules.",
    ),
    "SP014": RuleDef(
        "SP014",
        "note",
        "Alert has no 'for' duration",
        "Alerts without 'for' may page on transient spikes; consider adding a hold duration.",
    ),
    "SP015": RuleDef(
        "SP015",
        "warning",
        "Recording rule references unknown recording dependency",
        "A recording rule expression references another recording-style name "
        "not defined in scanned files.",
    ),
    "SP016": RuleDef(
        "SP016",
        "error",
        "Rule has both alert and record fields",
        "A single rule entry must not define both 'alert' and 'record'.",
    ),
    "SP017": RuleDef(
        "SP017",
        "warning",
        "High-cardinality label used in aggregation-by (heuristic)",
        "Grouping by user_id/request_id/email/token-like labels risks cardinality explosion.",
    ),
    "SP018": RuleDef(
        "SP018",
        "error",
        "YAML document is not a Prometheus rule file",
        "Expected a mapping with a top-level 'groups' list.",
    ),
}


def list_rules() -> list[RuleDef]:
    return [RULES[k] for k in sorted(RULES)]
