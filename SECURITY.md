# Security Policy — baysoz-signalpact

**Baysöz Labs** — <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
|---|---:|
| 0.1.x | Yes |

## Security model

`signalpact` is an offline static analyzer. It:

- reads local YAML files selected by the user;
- parses with `yaml.safe_load_all` (no arbitrary Python object deserialization);
- performs regex/string analysis in-process;
- writes output only to stdout or an explicit `--output` path;
- makes no network requests and spawns no subprocesses.

## Threat considerations

- **Malicious YAML**: handled via safe loader; parser exceptions are reported as findings/errors, not crashes with trace dumps.
- **Path inputs**: treated as local filesystem paths; no shell interpolation.
- **ReDoS risk**: regexes are anchored/simple and run over small config files; no untrusted remote input.
- **Sensitive data**: tool does not upload scanned content. Users should still avoid committing secret-bearing rule files.

## Reporting a vulnerability

Report privately to **Baysöz Labs** at <baysozlabs@proton.me> with:

- affected version (`signalpact --version`),
- reproduction input (sanitized),
- impact assessment.

We aim to acknowledge within 5 business days.
