"""Prometheus rule analyzer.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .model import Finding, ScanResult
from .rules import RULES

DURATION_RE = re.compile(
    r"^(?:(?:[0-9]+)y)?(?:(?:[0-9]+)w)?(?:(?:[0-9]+)d)?"
    r"(?:(?:[0-9]+)h)?(?:(?:[0-9]+)m)?(?:(?:[0-9]+)s)?(?:(?:[0-9]+)ms)?$"
)
SIMPLE_DURATION_RE = re.compile(r"^[0-9]+(?:ms|s|m|h|d|w|y)(?:[0-9]+(?:ms|s|m|h|d|w|y))*$")
RECORDING_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*:[a-zA-Z0-9_:]+:[a-zA-Z0-9_:]+$")
RECORDING_REF_RE = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]*(?::[a-zA-Z0-9_]+){2,})\b")
RATE_WINDOW_RE = re.compile(r"\b(?:rate|irate|increase)\s*\((?P<body>[^)]*)\)\s*", re.DOTALL)
WINDOW_TAIL_RE = re.compile(
    r"\[\s*([0-9]+(?:ms|s|m|h|d|w|y)(?:[0-9]+(?:ms|s|m|h|d|w|y))*)\s*\]\s*$"
)
BY_LABEL_RE = re.compile(
    r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\((?P<labels>[^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
LABEL_TOKEN_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")

HIGH_CARD_LABELS = {
    "user_id",
    "userid",
    "user",
    "request_id",
    "req_id",
    "trace_id",
    "span_id",
    "session_id",
    "session",
    "email",
    "ip",
    "client_ip",
    "path",
    "url",
    "uri",
    "token",
    "api_key",
    "apikey",
    "authorization",
}


@dataclass(slots=True)
class _RuleIndex:
    recording_names: set[str]


def _rule(rule_id: str) -> tuple[str, str]:
    r = RULES[rule_id]
    return r.severity, r.description


def _finding(
    rule_id: str,
    message: str,
    file: str,
    *,
    line: int = 1,
    group: str = "",
    name: str = "",
) -> Finding:
    severity, help_text = _rule(rule_id)
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        file=file,
        line=line,
        group=group,
        name=name,
        help=help_text,
    )


def _is_mapping(value: Any) -> bool:
    return isinstance(value, dict)


def _is_sequence(value: Any) -> bool:
    return isinstance(value, list)


def _parse_duration_seconds(value: str) -> int | None:
    if not isinstance(value, str) or not value or not SIMPLE_DURATION_RE.match(value):
        return None
    # Prometheus allows compound durations like 1h30m.
    units = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
    total = 0.0
    for num, unit in re.findall(r"([0-9]+)(ms|s|m|h|d|w|y)", value):
        total += int(num) * units[unit]
    if total <= 0:
        return None
    # sub-second not representable as int seconds for comparisons; return 0 sentinel as 1ms+
    if total < 1:
        return 0
    return int(total)


def _line_for_name(text: str, name: str, kind: str) -> int:
    # Best-effort line lookup for deterministic-ish locations.
    if not name:
        return 1
    patterns = [
        rf"^\s*{re.escape(kind)}\s*:\s*['\"]?{re.escape(name)}['\"]?\s*$",
        rf"^\s*{re.escape(kind)}\s*:\s*{re.escape(name)}\s*$",
    ]
    for i, line in enumerate(text.splitlines(), start=1):
        for pat in patterns:
            if re.match(pat, line):
                return i
    # fallback: bare name
    for i, line in enumerate(text.splitlines(), start=1):
        if name in line and kind in line:
            return i
    return 1


def _line_for_group(text: str, group_name: str) -> int:
    if not group_name:
        return 1
    pat = rf"^\s*-?\s*name\s*:\s*['\"]?{re.escape(group_name)}['\"]?\s*$"
    for i, line in enumerate(text.splitlines(), start=1):
        if re.match(pat, line):
            return i
    return 1


def _collect_recording_names(doc: Any) -> set[str]:
    names: set[str] = set()
    if not _is_mapping(doc):
        return names
    groups = doc.get("groups")
    if not _is_sequence(groups):
        return names
    for group in groups:
        if not _is_mapping(group):
            continue
        rules = group.get("rules")
        if not _is_sequence(rules):
            continue
        for rule in rules:
            if _is_mapping(rule):
                rec = rule.get("record")
                if isinstance(rec, str) and rec.strip():
                    names.add(rec.strip())
    return names


def _scan_rule_expr(
    expr: str,
    *,
    file: str,
    line: int,
    group: str,
    name: str,
    index: _RuleIndex,
    is_alert: bool,
    is_record: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    # rate/irate window heuristic
    for m in RATE_WINDOW_RE.finditer(expr):
        fn_name = m.group(0).split("(", 1)[0].strip()
        body = m.group("body")
        wm = WINDOW_TAIL_RE.search(body.strip())
        if wm:
            dur = wm.group(1)
            secs = _parse_duration_seconds(dur)
            if secs is not None and secs < 120:
                findings.append(
                    _finding(
                        "SP012",
                        f"{name or '<rule>'}: {fn_name}() window '{dur}' is < 2m; "
                        "may be fragile for alerting/slo math",
                        file,
                        line=line,
                        group=group,
                        name=name,
                    )
                )
        if is_alert and fn_name == "irate":
            findings.append(
                _finding(
                    "SP013",
                    f"Alert '{name}': uses irate(); prefer rate() for stable alerting",
                    file,
                    line=line,
                    group=group,
                    name=name,
                )
            )

    # recording dependency references
    if is_record:
        for ref in RECORDING_REF_RE.findall(expr):
            if ref == name:
                continue
            # Only flag refs that look like recording names and are absent from scanned set.
            if ref.count(":") >= 2 and ref not in index.recording_names:
                findings.append(
                    _finding(
                        "SP015",
                        f"Recording rule '{name}' references '{ref}' which is not defined "
                        "in scanned rule files",
                        file,
                        line=line,
                        group=group,
                        name=name,
                    )
                )

    # high-cardinality by/without labels
    for m in BY_LABEL_RE.finditer(expr):
        labels_raw = m.group("labels")
        for token in LABEL_TOKEN_RE.findall(labels_raw):
            norm = token.lower()
            if norm in HIGH_CARD_LABELS:
                findings.append(
                    _finding(
                        "SP017",
                        f"{name or '<rule>'}: groups by high-cardinality/PII-prone "
                        f"label '{token}'",
                        file,
                        line=line,
                        group=group,
                        name=name,
                    )
                )
    return findings


def _scan_rule(
    rule: Any,
    *,
    file: str,
    text: str,
    group_name: str,
    seen_alerts: set[str],
    seen_records: set[str],
    index: _RuleIndex,
) -> tuple[list[Finding], bool, bool]:
    findings: list[Finding] = []
    if not _is_mapping(rule):
        findings.append(
            _finding(
                "SP002",
                f"Rule entry in group '{group_name or '<unnamed>'}' is not a mapping",
                file,
                line=_line_for_group(text, group_name),
                group=group_name,
            )
        )
        return findings, False, False

    alert = rule.get("alert")
    record = rule.get("record")
    is_alert = isinstance(alert, str) and bool(alert.strip())
    is_record = isinstance(record, str) and bool(record.strip())
    name = alert.strip() if is_alert else (record.strip() if is_record else "")
    kind = "alert" if is_alert else ("record" if is_record else "")
    line = _line_for_name(text, name, kind) if kind else _line_for_group(text, group_name)

    if is_alert and is_record:
        findings.append(
            _finding(
                "SP016",
                f"Rule '{name}' defines both 'alert' and 'record'",
                file,
                line=line,
                group=group_name,
                name=name,
            )
        )

    expr = rule.get("expr")
    if is_alert:
        if not isinstance(expr, str) or not expr.strip():
            findings.append(
                _finding(
                    "SP003",
                    f"Alert '{name or '<unnamed>'}' is missing a non-empty expr",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )
        if name in seen_alerts:
            findings.append(
                _finding(
                    "SP009",
                    f"Duplicate alert name '{name}' in group '{group_name}'",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )
        seen_alerts.add(name)

        labels = rule.get("labels")
        annotations = rule.get("annotations")
        labels_map = labels if _is_mapping(labels) else {}
        ann_map = annotations if _is_mapping(annotations) else {}

        sev = labels_map.get("severity")
        if not isinstance(sev, str) or not sev.strip():
            findings.append(
                _finding(
                    "SP006",
                    f"Alert '{name}' missing labels.severity",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )

        runbook = ann_map.get("runbook_url") or ann_map.get("runbook")
        if not isinstance(runbook, str) or not runbook.strip():
            findings.append(
                _finding(
                    "SP007",
                    f"Alert '{name}' missing annotations.runbook_url/runbook",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )

        summary = ann_map.get("summary")
        description = ann_map.get("description")
        has_summary = isinstance(summary, str) and bool(summary.strip())
        has_desc = isinstance(description, str) and bool(description.strip())
        if not (has_summary or has_desc):
            findings.append(
                _finding(
                    "SP008",
                    f"Alert '{name}' missing annotations.summary/description",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )

        if "for" not in rule:
            findings.append(
                _finding(
                    "SP014",
                    f"Alert '{name}' has no 'for' duration",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )

    elif is_record:
        if not isinstance(expr, str) or not expr.strip():
            findings.append(
                _finding(
                    "SP004",
                    f"Recording rule '{name or '<unnamed>'}' is missing a non-empty expr",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )
        if name in seen_records:
            findings.append(
                _finding(
                    "SP010",
                    f"Duplicate recording rule name '{name}' in group '{group_name}'",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )
        seen_records.add(name)
        if not RECORDING_NAME_RE.match(name):
            findings.append(
                _finding(
                    "SP011",
                    "Recording rule "
                    f"'{name}' does not match level:metric:operations naming convention",
                    file,
                    line=line,
                    group=group_name,
                    name=name,
                )
            )
    else:
        # Neither alert nor record - could be malformed
        if _is_mapping(rule):
            if "expr" in rule:
                findings.append(
                    _finding(
                        "SP002",
                        f"Rule entry in group '{group_name}' has expr but neither "
                        "'alert' nor 'record'",
                        file,
                        line=line,
                        group=group_name,
                    )
                )
            else:
                findings.append(
                    _finding(
                        "SP002",
                        f"Rule entry in group '{group_name}' is missing 'alert'/'record'",
                        file,
                        line=line,
                        group=group_name,
                    )
                )

    # duration checks
    for field in ("for", "keep_firing_for"):
        if field in rule:
            value = rule[field]
            if not isinstance(value, str) or _parse_duration_seconds(value) is None:
                findings.append(
                    _finding(
                        "SP005",
                        f"{name or '<rule>'}: invalid {field} duration {value!r}",
                        file,
                        line=line,
                        group=group_name,
                        name=name,
                    )
                )

    if isinstance(expr, str) and expr.strip():
        findings.extend(
            _scan_rule_expr(
                expr,
                file=file,
                line=line,
                group=group_name,
                name=name,
                index=index,
                is_alert=is_alert,
                is_record=is_record,
            )
        )

    return findings, is_alert, is_record


def scan_file(path: Path, index: _RuleIndex | None = None) -> ScanResult:
    result = ScanResult(files_checked=1)
    text = path.read_text(encoding="utf-8")
    try:
        docs = list(yaml.safe_load_all(text))
    except Exception as exc:  # noqa: BLE001 - surface parse error as finding
        result.findings.append(
            _finding("SP018", f"YAML parse error: {exc}", str(path))
        )
        return result

    # Build index from this file if not supplied (single-file mode)
    local_index = index
    if local_index is None:
        names: set[str] = set()
        for doc in docs:
            names |= _collect_recording_names(doc)
        local_index = _RuleIndex(recording_names=names)

    saw_rule_doc = False
    for doc in docs:
        if doc is None:
            continue
        if not _is_mapping(doc) or "groups" not in doc:
            # Ignore non-rule YAML when it clearly belongs to another schema.
            # Flag unknown YAML docs that were selected as rule inputs.
            non_rule_keys = ("apiVersion", "kind", "receivers", "route", "scrape_configs")
            if _is_mapping(doc) and any(k in doc for k in non_rule_keys):
                continue
            result.findings.append(
                _finding(
                    "SP018",
                    "YAML document is not a Prometheus rule file "
                    "(missing top-level 'groups')",
                    str(path),
                )
            )
            continue
        groups = doc.get("groups")
        if not _is_sequence(groups):
            result.findings.append(
                _finding("SP018", f"'groups' must be a list in {path}", str(path))
            )
            continue
        saw_rule_doc = True
        for group in groups:
            result.groups_checked += 1
            if not _is_mapping(group):
                result.findings.append(
                    _finding("SP001", "Rule group entry is not a mapping", str(path))
                )
                continue
            group_name = group.get("name")
            if not isinstance(group_name, str) or not group_name.strip():
                result.findings.append(
                    _finding("SP001", "Rule group missing non-empty 'name'", str(path), line=1)
                )
                group_name = ""
            else:
                group_name = group_name.strip()
            rules = group.get("rules")
            if not _is_sequence(rules):
                result.findings.append(
                    _finding(
                        "SP002",
                        f"Group '{group_name or '<unnamed>'}' has missing/invalid 'rules' list",
                        str(path),
                        line=_line_for_group(text, group_name),
                        group=group_name,
                    )
                )
                continue
            seen_alerts: set[str] = set()
            seen_records: set[str] = set()
            for rule in rules:
                findings, is_alert, is_record = _scan_rule(
                    rule,
                    file=str(path),
                    text=text,
                    group_name=group_name,
                    seen_alerts=seen_alerts,
                    seen_records=seen_records,
                    index=local_index,
                )
                result.findings.extend(findings)
                if is_alert:
                    result.alerts_checked += 1
                if is_record:
                    result.records_checked += 1

    if not saw_rule_doc and not result.findings:
        # empty file / only comments
        pass
    return result


def collect_paths(inputs: list[str]) -> list[Path]:
    paths: list[Path] = []
    for raw in inputs:
        p = Path(raw)
        if p.is_dir():
            for ext in ("*.yml", "*.yaml"):
                paths.extend(sorted(p.rglob(ext)))
        elif p.is_file():
            paths.append(p)
        else:
            raise FileNotFoundError(f"Input path not found: {raw}")
    # de-dup while preserving order
    seen: set[Path] = set()
    out: list[Path] = []
    for p in paths:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            out.append(p)
    return out


def build_index(paths: list[Path]) -> _RuleIndex:
    names: set[str] = set()
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
            docs = list(yaml.safe_load_all(text))
        except Exception:  # noqa: BLE001,S112 - index build is best-effort
            continue
        for doc in docs:
            names |= _collect_recording_names(doc)
    return _RuleIndex(recording_names=names)


def scan_paths(inputs: list[str]) -> ScanResult:
    paths = collect_paths(inputs)
    index = build_index(paths)
    result = ScanResult()
    for path in paths:
        file_result = scan_file(path, index=index)
        result.files_checked += file_result.files_checked
        result.groups_checked += file_result.groups_checked
        result.alerts_checked += file_result.alerts_checked
        result.records_checked += file_result.records_checked
        result.findings.extend(file_result.findings)
    # deterministic ordering
    result.findings.sort(key=lambda f: (f.file, f.line, f.rule_id, f.name, f.message))
    return result
