# Scoras PQC — technical design

Architecture document for maintainers and for the coding agent that builds the
project. Primary language: **Rust**.

## Principles (non-negotiable)

1. **Never implement cryptography.** Only audited libraries (rustls, aws-lc-rs,
   RustCrypto). Scoras PQC analyzes and advises; it does not write crypto.
2. **Single static binary, no runtime dependency.** No Python, no system
   OpenSSL. The hybrid TLS probe is embedded via rustls + aws-lc-rs. Prefer a
   `musl` target so one Linux binary runs on every distribution.
3. **`scan` is read-only and offline.** It never changes files and never touches
   the network. Only `tls` connects, handshake-only, to the given hosts.
4. **Honest method.** Every report states that detection is pattern-based, with
   false positives, and that this is not a certification or audit.
5. **Secrets redacted.** Report shows file and line, never the secret value.
6. **Scoras brand throughout** modules, output strings and docs.

## Starting point

Two Rust programs already exist and are the foundation, to be unified under one
CLI. Their source ships in `reference/`:

- **cripto-check** → becomes `scoras-pqc scan` (static inventory). Rule engine
  over regex, tree walk with `walkdir`, redaction, Markdown/CSV output.
- **termometro-pq** → becomes `scoras-pqc tls` (live probe). Browser-like offer
  (X25519MLKEM768 first), rustls + aws-lc-rs, two rounds, no session resumption.

Most of v0.1 is unifying these two and standardizing output — not greenfield work.

## CLI shape (use `clap`)

```
scoras-pqc scan   --root <dir> --out <dir> [--format md,json,sarif,cbom]
                                  [--fail-on high|medium] [--ignore .pqcignore]
                                  [--lang en|pt]
scoras-pqc tls    --hosts <csv> --out <dir> [--rounds 2] [--concurrency 8]
scoras-pqc report --in <dir> --out <dir>    # merges scan + tls
scoras-pqc version
```

## Modules

- `scan/` — inventory engine: `rules.rs` (id, category, severity, regex, file
  extensions, redact flag — embedded now, externalizable to TOML later),
  `walk.rs` (tree walk; skip `.git`, `node_modules`, `target`, `venv`,
  `__pycache__`, `vendor`, `site-packages`; size limit; skip binary),
  `file_rules.rs` (whole-file rules: fake-PQC, CBC/CTR-without-MAC),
  `redact.rs`.
- `tls/` — live probe (from termometro).
- `model.rs` — shared `Finding` type (severity, category, rule, file, line,
  snippet; for TLS: host, negotiated group, certificate).
- `output/` — `md.rs`, `json.rs`, `sarif.rs`, `cbom.rs`, `svg.rs`.
- `ignore.rs` — `.pqcignore` (path glob per line; `rule:<id>`; `<file>:<line>`).
- `i18n.rs` — English and Portuguese strings, selected by `--lang` or `LANG`.

## Output formats

- **Markdown** — summary by category, findings by severity, what each category
  means, limitations. For humans.
- **JSON** — stable finding list for automation.
- **SARIF 2.1.0** — imports into GitHub code scanning (Security tab). Validate
  against the official schema.
- **CBOM (CycloneDX)** — cryptography bill of materials: each crypto asset
  (algorithm, use, location). The biggest enterprise differentiator; see
  `docs/CBOM.md` (to write in v0.2). Validate against the CycloneDX schema.
- **SVG** — readiness bar chart per category (from termometro).

## Prioritization

Sort by severity, then by "harvest now, decrypt later": long-secrecy data behind
classic key exchange ranks first. v0.1: fixed severity per rule. v0.2+: let the
user declare secrecy horizon per path.

## Brazil layer (secondary)

A small module mapping each finding category to the relevant LGPD and Resolução
CMN 5.274 points, emitted as a report section and a JSON field. Lives under
`docs/pt-BR/` and `i18n`. It is guidance, not legal advice. This is a secondary
branch, not the core product.

## Testing

- Rule tests: a fixtures tree with positive and negative cases per rule
  (including must-not-fire cases: a variable named `des`, a token in a `tests/`
  file → low severity, a secret read from an env var via `$(...)`).
- TLS test: local servers (one hybrid, one classic) plus a non-resolving host.
- Format tests: validate SARIF and CBOM against their schemas.
- `--fail-on`: assert exit code 1 at the requested level.

## Out of scope

- Compiled binaries / APK reverse engineering.
- Semantic (data-flow) analysis — pair with semgrep for that.
- Automatic migration in v1 (see roadmap).
