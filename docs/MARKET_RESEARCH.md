# Market Research — baysoz-signalpact

**Baysöz Labs** — <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg  
Date: 2026-04-04  
Domain: `systems-observability` (Prometheus alerting / rule operations)

## 1. Problem statement

Prometheus alert and recording rules are production control-plane artifacts: they decide when humans are paged, which SLOs are computed, and which dashboards stay trustworthy. In practice, rule files drift into operationally unsafe states that plain YAML syntax checks do not catch:

- alerts without `severity` labels break routing/escalation in Alertmanager;
- alerts without `runbook_url`/`runbook` annotations create responder dead-ends;
- missing `summary`/`description` makes notifications unactionable;
- duplicate alert names in a group create ambiguous silences and confusing UI state;
- invalid `for` durations (`10minutes`) fail at load time or silently diverge from intent;
- fragile `rate(...[30s])` / `irate()` patterns create noisy or misleading alerts;
- recording rule names that ignore `level:metric:operations` conventions break discoverability and aggregation hygiene;
- high-cardinality `by (user_id, request_id, ...)` groupings create cost/cardinality incidents;
- broken recording-rule references indicate refactors that silently orphan expressions.

These are not hypothetical. They are the routine failure modes behind "why didn't we get paged / why did we get paged / why is this alert useless" incidents in SRE teams.

## 2. Ecosystem scan (live)

### Existing tools / signals

| Project | Stars (observed) | Gap |
|---|---:|---|
| `cloudflare/pint` (Go) | ~1065 | Powerful PromQL/Prometheus linter with live checks; heavier config/runtime model, not a small zero-service Python policy oracle focused on responder-contract metadata and SARIF-first CI ergonomics. |
| `prometheus/prometheus` `promtool` | core project | Validates syntax/rules but does not enforce org policy like runbook/severity/summary contracts or CI-oriented SARIF policy findings. |
| `prometheus/alertmanager` `amtool` | core project | Routing/config checks, not rule operational metadata policy. |
| `baysoz-amcanon` (Baysöz Labs) | internal portfolio | Covers Alertmanager routing + basic Prometheus rule conformance; does not model PromQL window/irate heuristics, recording naming conventions, runbook/summary contracts as a focused alert-policy gate. |
| `baysoz-rulegraph` (Baysöz Labs) | internal portfolio | Recording-rule dependency graph/ordering; complementary, not an alert responder-contract linter. |
| `baysoz-sloburn` (Baysöz Labs) | internal portfolio | SLO burn-rate policy generation/validation; not general rule hygiene. |
| ad-hoc scripts / blog checklists | n/a | Non-deterministic, not CI-gated, no SARIF. |

### Observed gap

There is room for a **small, offline, deterministic, SARIF-native** rule policy gate that enforces responder and operational contracts on Prometheus rule files with zero network access. Teams need this in CI next to `promtool check rules`, not as a replacement for Prometheus itself.

## 3. Why this is non-trivial and needed

- **Real production impact:** bad alert metadata causes missed/slow incident response.
- **Shift-left:** catches contract drift before rules reach Prometheus.
- **Deterministic:** same input => same findings/order => stable CI baselines.
- **Composable:** emits SARIF 2.1.0 for GitHub code scanning / CI artifacts.
- **No heavy deps/services:** pure Python + PyYAML, no Prometheus server, no TSDB, no LLM.

## 4. Target users

- SRE/platform teams maintaining PrometheusRule manifests or raw rule YAML.
- CI pipelines gating observability config PRs.
- Service owners who need a minimum operational contract for alerts.

## 5. Differentiation

`baysoz-signalpact` focuses on the **operational contract** of rules (responder readiness + safe expression heuristics + naming hygiene) rather than only syntax. It complements `promtool`/`pint`:

- `promtool`: "is this valid Prometheus?"
- `pint`: deep PromQL/liveness linting (Go, broader runtime model).
- `signalpact`: "is this alert safe/actionable for humans and CI policy?" (Python, offline, SARIF-first, zero services).

## 6. Risk / ethics

- No network calls, no telemetry, no data exfiltration.
- Static analysis only; never executes PromQL against live systems.
- Heuristics are conservative and labeled as warnings/notes to avoid false-certainty.

## 7. Decision

Build `baysoz-signalpact`: an offline Prometheus alert/recording rule operational-contract oracle with deterministic text/JSON/SARIF outputs and CI gate exit codes, maintained by Baysöz Labs.
