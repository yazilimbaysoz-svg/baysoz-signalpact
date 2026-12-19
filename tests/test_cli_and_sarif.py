from __future__ import annotations

import json
from pathlib import Path

from signalpact.cli import main


def _write(tmp_path: Path, name: str, content: str) -> str:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


GOOD = """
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
"""

BAD = """
groups:
  - name: g
    rules:
      - alert: A
        expr: sum(rate(x_total[30s])) > 0
        labels:
          team: t
        annotations:
          dashboard: d
"""


def test_cli_json_pass(tmp_path: Path, capsys) -> None:
    path = _write(tmp_path, "good.yml", GOOD)
    rc = main(["scan", path, "--format", "json", "--fail-on", "error"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert rc == 0
    assert data["ok"] is True
    assert data["summary"]["errors"] == 0


def test_cli_text_fail_on_warning(tmp_path: Path, capsys) -> None:
    path = _write(tmp_path, "bad.yml", BAD)
    rc = main(["scan", path, "--format", "text", "--fail-on", "warning"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "SP006" in out
    assert "Baysöz Labs" in out


def test_cli_sarif_output_file(tmp_path: Path) -> None:
    path = _write(tmp_path, "bad.yml", BAD)
    out_file = tmp_path / "out.sarif"
    rc = main(["scan", path, "--format", "sarif", "-o", str(out_file), "--fail-on", "never"])
    assert rc == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "baysoz-signalpact"
    assert data["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"
    rule_ids = {r["id"] for r in data["runs"][0]["tool"]["driver"]["rules"]}
    assert "SP006" in rule_ids


def test_cli_rules_command(capsys) -> None:
    rc = main(["rules"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SP001" in out
    assert "Baysöz Labs" in out


def test_cli_version(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "baysoz-signalpact" in out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_cli_missing_path(capsys) -> None:
    rc = main(["scan", "nope.yml"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "not found" in err.lower()
