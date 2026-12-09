# Scoras PQC: design principles and scope

The principles every change must respect, and what the project deliberately
does not do. For the implementation (pipelines, modules, data model) see
[ARCHITECTURE.md](ARCHITECTURE.md). Contributors and coding agents also follow
[AGENTS.md](../AGENTS.md).

## Principles (non-negotiable)

1. **Never implement cryptography.** Only audited libraries (rustls, aws-lc-rs,
   RustCrypto). Scoras PQC analyzes and advises; it does not write crypto.
2. **Single static binary, no runtime dependency.** No Python, no system
   OpenSSL. The hybrid TLS probe is embedded via rustls + aws-lc-rs, with AWS-LC
   always built from vendored source. A `musl` build runs on every Linux
   distribution.
3. **`scan` is read-only and offline.** It never changes files and never touches
   the network. Only `tls` and `ssh` connect, to the hosts given on the command line: `tls` handshake only, `ssh` banner and key exchange offer only.
4. **Honest method.** Every report states that detection is pattern-based, with
   false positives, and that it is not a certification or an audit.
5. **Secrets redacted.** Reports show file and line, never the secret value.
6. **No automatic migration.** Until v0.4 the tool never proposes code changes;
   from then on it only proposes a diff, validated externally and reviewed by a
   human.
7. **Scoras brand throughout** modules, output strings and docs.

## Commands

| Command | Status |
|---|---|
| `scoras-pqc scan` | v0.1 |
| `scoras-pqc tls` | v0.1 |
| `scoras-pqc version` | v0.1 |
| `--format sarif` for `scan` | v0.2 |
| `--format cbom` for `scan` | v0.2 |
| `scoras-pqc report --in DIR` (merge scan and tls) | Planned, v0.2 |

## Output formats

- **Markdown**: for people; localized (English, Portuguese).
- **JSON**: stable (`schema_version` 1) for automation.
- **CSV**: for spreadsheets; formula-safe.
- **SVG**: readiness chart per category for `tls`.
- **SARIF 2.1.0**: code scanning (`findings.sarif`), validated against the
  official schema in CI.
- **CBOM, CycloneDX 1.6 or 1.7**: a cryptography bill of materials listing
  each cryptographic asset (algorithm, protocol, key material) with where it
  was found (`cbom.cdx.json`). Validated against the official schemas in CI;
  [CBOM.md](CBOM.md) describes the mapping.

## Prioritization

Severity is migration priority. Within a severity, key establishment exposed to
harvest-now-decrypt-later comes first. v0.1 uses a fixed severity per rule;
later versions may let users declare a secrecy horizon per path.

## Brazil layer (secondary, planned)

A small mapping from each finding category to the relevant LGPD articles and
Resolução CMN 5.274 points, emitted as a report section and a JSON field. It is
guidance, not legal advice, and it is secondary to the core product. The current
note is in [pt-BR/BRASIL-LGPD.md](pt-BR/BRASIL-LGPD.md).

## Testing strategy

- Unit tests per rule (positive and negative lines) next to the rule engine.
- Fixtures per rule in `tests/fixtures/rules/<id>/`, enforced by
  `tests/rule_fixtures.rs`, including the must-not-fire cases (a variable named
  `des`, a secret read via `$(...)`, a token in a test file reported as low).
- End-to-end CLI tests through the real binary (`tests/cli_scan.rs`).
- TLS tests against in-process servers, one hybrid and one classic, plus an
  expiring certificate, a closed port, an untrusted CA and a non-resolving host
  (`tests/tls_local.rs`). No external network.
- Generated documentation checked for drift (`tests/docs_sync.rs`).
- JSON reports validated against `schemas/`, SARIF against the official
  SARIF 2.1.0 schema and the CBOM against the official CycloneDX 1.6 and 1.7
  schemas (`tests/json_schema.rs`, `tests/sarif.rs`, `tests/cbom.rs`).

## Out of scope

- Reverse engineering compiled binaries, container images or mobile packages.
- Semantic (data-flow) analysis; pair with a dedicated data-flow tool for that.
- Writing any new cryptography.
- Any certification, seal or compliance attestation.
- Automatic migration in v1 (see the [roadmap](ROADMAP.md)).
