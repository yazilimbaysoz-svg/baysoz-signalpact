# baysoz-signalpact

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-signalpact/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-signalpact/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0f766e)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Runtime deps](https://img.shields.io/badge/runtime-PyYAML%20only-1f6feb)](pyproject.toml)

Offline Prometheus alert and recording-rule **operational-contract oracle** with deterministic text/JSON/SARIF CI gates.

Built and maintained by **Baysöz Labs** — <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg

## Why

Prometheus rules can be syntactically valid and still operationally dangerous: missing `severity` labels break routing, missing runbooks slow incidents, duplicate alert names confuse silences, `irate()`/tiny windows page on noise, and sloppy recording names or high-cardinality groupings quietly rot observability.

`signalpact` checks the responder/operational contract *before* rules reach Prometheus.

It complements (not replaces) `promtool` and `pint`:

| Tool | Focus |
|---|---|
| `promtool` | Prometheus syntax/validation |
| `pint` | Deep PromQL/liveness linting |
| `signalpact` | Offline responder-contract + hygiene policy, SARIF-first, zero services |

## Features

- **18 deterministic rules** for alert/recording contract hygiene.
- **Checks that matter in incidents**: severity, runbook, summary/description, duplicate names, invalid durations, fragile rate windows, `irate()` alerting, recording naming convention, unknown recording refs, high-cardinality grouping labels.
- **Outputs**: human text, JSON, SARIF 2.1.0.
- **CI gate**: `--fail-on error|warning|never`.
- **Offline & safe**: local YAML only, `yaml.safe_load_all`, no network, no subprocesses.
- **Python 3.13+**, minimal runtime dependency (`PyYAML`).

## Install

```bash
uv venv
uv pip install -e .
```

## Usage

```bash
# Scan files or directories
signalpact scan ./monitoring --format text

# JSON
signalpact scan rules.yml --format json

# SARIF for code scanning / CI artifacts
signalpact scan ./monitoring --format sarif -o signalpact.sarif --fail-on error

# List built-in rules
signalpact rules
```

## Real CLI output

```text
$ signalpact --version
baysoz-signalpact 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>

$ signalpact scan examples/bad-rules.yml --format text --fail-on never
baysoz-signalpact 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>

ERROR   SP001 examples/bad-rules.yml:1 - Rule group missing non-empty 'name'
WARNING SP006 examples/bad-rules.yml:4 [api/HighErrorRate] - Alert 'HighErrorRate' missing labels.severity
WARNING SP007 examples/bad-rules.yml:4 [api/HighErrorRate] - Alert 'HighErrorRate' missing annotations.runbook_url/runbook
WARNING SP008 examples/bad-rules.yml:4 [api/HighErrorRate] - Alert 'HighErrorRate' missing annotations.summary/description
ERROR   SP009 examples/bad-rules.yml:4 [api/HighErrorRate] - Duplicate alert name 'HighErrorRate' in group 'api'
WARNING SP012 examples/bad-rules.yml:4 [api/HighErrorRate] - HighErrorRate: rate() window '30s' is < 2m; may be fragile for alerting/slo math
NOTE    SP014 examples/bad-rules.yml:4 [api/HighErrorRate] - Alert 'HighErrorRate' has no 'for' duration
WARNING SP017 examples/bad-rules.yml:4 [api/HighErrorRate] - HighErrorRate: groups by high-cardinality/PII-prone label 'request_id'
ERROR   SP005 examples/bad-rules.yml:18 [api/BadFor] - BadFor: invalid for duration '10minutes'
WARNING SP012 examples/bad-rules.yml:28 [/api:http_requests:rate5m] - api:http_requests:rate5m: rate() window '1m' is < 2m; may be fragile for alerting/slo math
WARNING SP011 examples/bad-rules.yml:30 [/badname] - Recording rule 'badname' does not match level:metric:operations naming convention
WARNING SP017 examples/bad-rules.yml:30 [/badname] - badname: groups by high-cardinality/PII-prone label 'user_id'

Summary: files=1 groups=2 alerts=3 records=2 errors=3 warnings=8 notes=1 total=12
Attribution: Baysöz Labs <baysozlabs@proton.me> (https://github.com/yazilimbaysoz-svg)

$ signalpact scan examples/good-rules.yml --format json --fail-on error
{
  "ok": true,
  "files_checked": 1,
  "groups_checked": 2,
  "alerts_checked": 2,
  "records_checked": 2,
  "summary": {
    "errors": 0,
    "warnings": 0,
    "notes": 0,
    "total": 0
  },
  "findings": []
}
```

## Architecture

```mermaid
flowchart LR
    A[Rule YAML files / dirs] --> B[Loader]
    B --> C[Recording-name index]
    B --> D[Analyzer rules SP001-SP018]
    C --> D
    D --> E[Finding model]
    E --> F[Text]
    E --> G[JSON]
    E --> H[SARIF 2.1.0]
    E --> I[Exit code gate]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Rules

| ID | Severity | Description |
|---|---|---|
| SP001 | error | Invalid/missing rule group name |
| SP002 | error | Rule entry malformed / missing alert-record kind |
| SP003 | error | Alert missing non-empty `expr` |
| SP004 | error | Recording rule missing non-empty `expr` |
| SP005 | error | Invalid `for`/`keep_firing_for` duration |
| SP006 | warning | Alert missing `labels.severity` |
| SP007 | warning | Alert missing `annotations.runbook_url`/`runbook` |
| SP008 | warning | Alert missing `annotations.summary`/`description` |
| SP009 | error | Duplicate alert name within group |
| SP010 | error | Duplicate recording rule name within group |
| SP011 | warning | Recording name not `level:metric:operations` |
| SP012 | warning | `rate/irate/increase` window < 2m (fragile) |
| SP013 | warning | Alert uses `irate()` |
| SP014 | note | Alert has no `for` duration |
| SP015 | warning | Recording expression references unknown recording rule |
| SP016 | error | Rule defines both `alert` and `record` |
| SP017 | warning | High-cardinality/PII-prone label in aggregation/grouping |
| SP018 | error | YAML not a Prometheus rule document / parse error |

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to <baysozlabs@proton.me>.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>.

## Attribution

`baysoz-signalpact` is a Baysöz Labs project.
- Vendor: **Baysöz Labs**
- Contact: <baysozlabs@proton.me>
- Repository: https://github.com/yazilimbaysoz-svg/baysoz-signalpact
