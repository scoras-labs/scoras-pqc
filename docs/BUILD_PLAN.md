# Scoras PQC — build plan (for the coding agent)

Step-by-step to implement v0.1 and v0.2. Built for you, the coding agent, to run
in stages, on branches, with tests at each step. Follow `AGENTS.md` throughout.

Starting point: the two Rust projects in `reference/` — `cripto-check/` and
`termometro-pq/`. Most of v0.1 is unifying them and standardizing output, not
writing from scratch.

Working rule: one step at a time; each ends with `cargo build`, `cargo test`,
`cargo clippy` and `cargo fmt --check` green, and its own commit. Never advance
on a red test. Never write cryptography.

## Step 0 — Skeleton

- New Rust project `scoras-pqc` (binary `scoras-pqc`), `clap` for subcommands.
- Bring the dependencies already used: `regex`, `walkdir`, `csv`, `serde`,
  `tokio`, `tokio-rustls`, `rustls` (provider `aws-lc-rs`), `webpki-roots`,
  `x509-parser`.
- Folder layout per `docs/DESIGN.md`.
- `LICENSE` (Apache-2.0), `NOTICE` (© Scoras Tecnologia Digital LTDA), license
  header in source files, `AGENTS.md` at the root.
- Accept: `scoras-pqc version` builds and runs.

## Step 1 — `scan` (from cripto-check)

- Port the rule engine from `reference/cripto-check` into `scan/`.
- Apply the two noise fixes:
  - DES rule must not match a variable named `des`. Require the uppercase acronym
    isolated (`\bDES\b`, `\b3DES\b`) or near cipher context (`cipher`, `crypt`,
    `DES/`, `DESede`). Verify `des = describe(item)` produces no finding.
  - Files under `tests/`, `test/`, `spec/`, `__tests__/`, or named `test_*`,
    `*.test.*`, `*.spec.*` → low-severity category `secret-in-test`.
- Keep secret redaction in the snippet.
- Accept: the fixtures tree (Step 4) yields exactly the expected findings; a
  real repository shows no false positive on variable names.

## Step 2 — `tls` (from termometro)

- Port termometro into `tls/` as a subcommand.
- Keep: browser-like offer (X25519MLKEM768 first), two rounds, no session
  resumption, configurable concurrency and timeout, `--ca` and `--port` for local
  testing, skip invalid CSV lines with a warning.
- Standardize output through the shared `model.rs`.
- Accept: against the local test servers, detects hybrid on the `--pq` server and
  classic on the other.

## Step 3 — Unified output

- `output/md.rs` (reuse the existing report text), `output/json.rs`.
- `--format` accepting a list (`md,json`).
- `i18n.rs`: English and Portuguese; select via `--lang` (default: `LANG`, else
  English). English is the default and primary.
- `ignore.rs`: `.pqcignore` (path glob per line; `rule:<id>`; `<file>:<line>`).
- Accept: an ignored finding disappears; the rest remain.

## Step 4 — Tests

- `tests/fixtures/`: positive and negative cases per rule, including must-not-fire
  cases (variable `des`; token in a test file → low; secret read from env var via
  `$(...)`).
- TLS test with local servers (see `reference/termometro-pq/examples/servidor_teste.rs`)
  plus a non-resolving host.
- `--fail-on` exit-code test (Step 6).
- Accept: `cargo test` green.

## Step 5 — Package v0.1

- English README (shipped), `CONTRIBUTING`, `CODE_OF_CONDUCT`.
- CI (GitHub Actions): build, test, clippy, fmt.
- Tag `v0.1.0`.

## Step 6 — SARIF, CBOM, CI gate (v0.2)

- `output/sarif.rs`: SARIF 2.1.0; validate against the schema. Goal: GitHub
  Security tab.
- `output/cbom.rs`: CycloneDX CBOM of crypto assets; validate against the schema.
  Write `docs/CBOM.md` (field mapping) before implementing.
- `--fail-on high|medium`: exit 1 at the requested level.
- `scoras-pqc report --in <dir>`: merge scan + tls.
- Accept: SARIF imports in GitHub; CBOM validates; `--fail-on high` returns 1 on
  a repo with a high finding, 0 on a clean one.

## Step 7 — Distribution + Brazil layer (v0.2)

- Release matrix: Linux musl (x86_64/aarch64), macOS universal, Windows.
- `install.sh`; Homebrew tap; Scoop bucket; `scoras-pqc-action` repo.
- `docs/pt-BR/BRASIL-LGPD.md`: per category, the LGPD and CMN 5.274 points, with
  the "guidance, not legal advice" caveat. Add the Brazil section to the report
  and a field to JSON. Secondary to the core, English-first product.

## Do NOT do in this phase

Automatic migration (that is v0.4, with external validation); any crypto
primitive; any dependency needing an external runtime (Python, OpenSSL); network
access in `scan`.
