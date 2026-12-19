from __future__ import annotations

from pathlib import Path

from signalpact.analyzer import scan_paths


def _write(tmp_path: Path, name: str, content: str) -> str:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


def test_good_rules_have_no_errors(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "good.yml",
        """
groups:
  - name: g
    rules:
      - alert: A
        expr: vector(1) > 0
        for: 5m
        labels:
          severity: page
        annotations:
          summary: s
          runbook_url: https://example.com/r
""",
    )
    result = scan_paths([path])
    assert result.errors == 0
    assert result.alerts_checked == 1


def test_missing_severity_and_runbook(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "bad.yml",
        """
groups:
  - name: g
    rules:
      - alert: A
        expr: sum(rate(x_total[5m])) > 0
        for: 5m
        labels:
          team: t
        annotations:
          summary: s
""",
    )
    result = scan_paths([path])
    ids = {f.rule_id for f in result.findings}
    assert "SP006" in ids
    assert "SP007" in ids


def test_duplicate_alert_name(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "dup.yml",
        """
groups:
  - name: g
    rules:
      - alert: A
        expr: vector(1)
        for: 1m
        labels: {severity: page}
        annotations: {summary: s, runbook_url: https://x}
      - alert: A
        expr: vector(2)
        for: 1m
        labels: {severity: page}
        annotations: {summary: s, runbook_url: https://x}
""",
    )
    result = scan_paths([path])
    assert any(f.rule_id == "SP009" for f in result.findings)


def test_invalid_duration_and_missing_expr(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "bad.yml",
        """
groups:
  - name: g
    rules:
      - alert: A
        for: 10minutes
        labels: {severity: page}
        annotations: {summary: s, runbook_url: https://x}
""",
    )
    result = scan_paths([path])
    ids = {f.rule_id for f in result.findings}
    assert "SP003" in ids
    assert "SP005" in ids


def test_irate_and_short_window(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "bad.yml",
        """
groups:
  - name: g
    rules:
      - alert: A
        expr: sum(irate(http_requests_total[30s])) > 0
        for: 2m
        labels: {severity: page}
        annotations: {summary: s, runbook_url: https://x}
""",
    )
    result = scan_paths([path])
    ids = {f.rule_id for f in result.findings}
    assert "SP012" in ids
    assert "SP013" in ids


def test_recording_name_and_unknown_ref(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "rec.yml",
        """
groups:
  - name: g
    rules:
      - record: badname
        expr: sum(job:other:rate5m)
""",
    )
    result = scan_paths([path])
    ids = {f.rule_id for f in result.findings}
    assert "SP011" in ids
    assert "SP015" in ids


def test_high_cardinality_label(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "card.yml",
        """
groups:
  - name: g
    rules:
      - record: job:x:rate5m
        expr: sum(rate(x_total[5m])) by (job, user_id)
""",
    )
    result = scan_paths([path])
    assert any(f.rule_id == "SP017" for f in result.findings)


def test_non_rule_yaml_is_flagged(tmp_path: Path) -> None:
    path = _write(tmp_path, "other.yml", "foo: bar\n")
    result = scan_paths([path])
    assert any(f.rule_id == "SP018" for f in result.findings)


def test_directory_scan(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.yml",
        """
groups:
  - name: g
    rules:
      - alert: A
        expr: vector(1)
        for: 1m
        labels: {severity: page}
        annotations: {summary: s, runbook_url: https://x}
""",
    )
    result = scan_paths([str(tmp_path)])
    assert result.files_checked == 1
    assert result.alerts_checked == 1
