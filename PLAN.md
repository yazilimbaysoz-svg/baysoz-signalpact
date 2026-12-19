# Plan — baysoz-signalpact

**Baysöz Labs** — <baysozlabs@proton.me>

## Objective

Ship a production-quality offline CLI/library that enforces Prometheus alert and recording-rule operational contracts with deterministic SARIF CI gates.

## Delivered scope

- [x] Market research and ecosystem gap analysis
- [x] Package scaffold (`pyproject.toml`, src layout, tests, docs, CI)
- [x] Rule engine for 18 operational-contract checks
- [x] Text/JSON/SARIF outputs
- [x] CI-grade exit codes (`--fail-on`)
- [x] Example good/bad rule fixtures
- [x] Quality gates: pytest, ruff, semgrep

## Non-goals (v0.1.0)

- No live Prometheus/Alertmanager querying.
- No PromQL parse tree evaluation beyond conservative static heuristics.
- No auto-fix/mutation of rule files.
- No network calls or telemetry.

## Next increments

- Parse `monitoring.coreos.com/v1` PrometheusRule manifests.
- Configurable policy profiles (required annotations/labels per team).
- Baseline/allowlist for incremental adoption.
- Optional SARIF fingerprinting for code-scanning dedupe.
