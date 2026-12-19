# Architecture — baysoz-signalpact

**Baysöz Labs** — <baysozlabs@proton.me>

## Overview

`signalpact` is a single-process offline CLI/library that scans Prometheus rule YAML files and emits deterministic findings.

```mermaid
flowchart LR
    A[Rule YAML files / dirs] --> B[Loader]
    B --> C[Rule Index\nrecording names]
    B --> D[Analyzer]
    C --> D
    D --> E[Finding Model]
    E --> F[Text Renderer]
    E --> G[JSON]
    E --> H[SARIF 2.1.0]
    E --> I[Exit Code Gate]
```

## Components

### `model.py`
- `Finding`: immutable rule hit (rule_id, severity, message, file, line, group, name, help).
- `ScanResult`: aggregate counters + deterministic finding list.

### `rules.py`
- Canonical rule catalog (`SP001`..`SP018`) with severity/title/description.
- Used by analyzer, SARIF metadata, and `signalpact rules`.

### `analyzer.py`
- Discovers `*.yml`/`*.yaml` inputs.
- Parses YAML with `yaml.safe_load_all`.
- Builds a cross-file recording-name index for dependency heuristics.
- Validates group/rule shape and Prometheus operational contracts.
- Applies conservative PromQL regex heuristics (window/irate/by labels/recording refs).
- Sorts findings deterministically: `(file, line, rule_id, name, message)`.

### `sarif.py`
- Emits SARIF 2.1.0 with tool driver metadata identifying Baysöz Labs.
- Maps severities to SARIF levels (`error`/`warning`/`note`).
- Includes rule descriptors and per-result locations.

### `cli.py`
- `signalpact scan <paths...> --format text|json|sarif --output <file> --fail-on error|warning|never`
- `signalpact rules`
- `--version` includes Baysöz Labs attribution.

## Rules

| ID | Severity | Meaning |
|---|---|---|
| SP001 | error | Invalid/missing rule group name |
| SP002 | error | Rule entry malformed / missing alert-record kind |
| SP003 | error | Alert missing non-empty `expr` |
| SP004 | error | Recording rule missing non-empty `expr` |
| SP005 | error | Invalid `for` / `keep_firing_for` duration |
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

## Trust boundaries

- Input is untrusted YAML/rule text from local files.
- Parser uses `yaml.safe_load_all` (no object constructors).
- No network, no subprocess execution, no shell evaluation.
- File outputs are only written when `--output` is explicitly provided.

## Determinism

- Directory traversal is sorted.
- Paths are de-duplicated by resolved path.
- Findings are sorted by stable key.
- SARIF rule metadata is emitted in stable order.

## Extension points

- Add rule packs (naming policies, team label requirements).
- Add PrometheusRule (`kind: PrometheusRule`) extraction.
- Add optional baseline suppression file.
