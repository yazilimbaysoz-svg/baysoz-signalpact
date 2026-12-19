"""CLI for baysoz-signalpact.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __author__, __email__, __version__
from .analyzer import scan_paths
from .model import ScanResult
from .rules import list_rules
from .sarif import to_sarif

BANNER = f"baysoz-signalpact {__version__} — by {__author__} <{__email__}>"


def _render_text(result: ScanResult) -> str:
    lines: list[str] = [BANNER, ""]
    if not result.findings:
        lines.append("PASS: no findings")
    else:
        for f in result.findings:
            loc = f"{f.file}:{f.line}"
            target = f" [{f.group}/{f.name}]" if (f.group or f.name) else ""
            lines.append(f"{f.severity.upper():7} {f.rule_id} {loc}{target} - {f.message}")
    lines.append("")
    lines.append(
        "Summary: "
        f"files={result.files_checked} groups={result.groups_checked} "
        f"alerts={result.alerts_checked} records={result.records_checked} "
        f"errors={result.errors} warnings={result.warnings} "
        f"notes={result.notes} total={len(result.findings)}"
    )
    lines.append(
        "Attribution: Baysöz Labs <baysozlabs@proton.me> "
        "(https://github.com/yazilimbaysoz-svg)"
    )
    return "\n".join(lines)


def _emit(payload: str, output: str | None) -> None:
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(payload)
            if not payload.endswith("\n"):
                fh.write("\n")
    else:
        sys.stdout.write(payload)
        if not payload.endswith("\n"):
            sys.stdout.write("\n")


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    if fail_on == "error":
        return 1 if result.errors > 0 else 0
    if fail_on == "warning":
        return 1 if (result.errors > 0 or result.warnings > 0) else 0
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        result = scan_paths(args.paths)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"error: failed to scan: {exc}", file=sys.stderr)
        return 2

    fmt = args.format
    if fmt == "json":
        payload = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    elif fmt == "sarif":
        payload = json.dumps(to_sarif(result), indent=2, ensure_ascii=False)
    else:
        payload = _render_text(result)
    _emit(payload, args.output)
    return _exit_code(result, args.fail_on)


def cmd_rules(_args: argparse.Namespace) -> int:
    lines = [BANNER, "", "Rules:"]
    for rule in list_rules():
        lines.append(f"- {rule.rule_id} [{rule.severity}] {rule.title}: {rule.description}")
    lines.append("")
    lines.append("Attribution: Baysöz Labs <baysozlabs@proton.me>")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="signalpact",
        description=(
            "baysoz-signalpact: offline Prometheus alert/recording rule "
            "operational-contract oracle with deterministic SARIF CI gates. "
            "Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog=(
            "Maintained by Baysöz Labs <baysozlabs@proton.me>. "
            "https://github.com/yazilimbaysoz-svg/baysoz-signalpact"
        ),
    )
    parser.add_argument("--version", action="version", version=BANNER)
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan Prometheus rule YAML files or directories")
    p_scan.add_argument("paths", nargs="+", help="Rule files or directories to scan")
    p_scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_scan.add_argument("--output", "-o", help="Write report to file instead of stdout")
    p_scan.add_argument(
        "--fail-on",
        choices=["error", "warning", "never"],
        default="error",
        help="Exit non-zero on selected severity threshold (default: error)",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_rules = sub.add_parser("rules", help="List built-in rules")
    p_rules.set_defaults(func=cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func: Any = args.func
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
