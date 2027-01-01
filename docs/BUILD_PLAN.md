# Build plan

The step-by-step plan used to build Scoras PQC, for contributors and coding
agents. Follow [AGENTS.md](../AGENTS.md) throughout.

Working rule: one step at a time, each on its own branch and commit, each ending
with `cargo build`, `cargo test`, `cargo clippy` and `cargo fmt --check` green
(`scripts/check.sh`). Never advance on a red test. Never write cryptography.

## Status

| Step | Scope | Release | Status |
|---|---|---|---|
| 0 | Skeleton and CLI | v0.1 | Done |
| 1 | `scan`: static inventory engine | v0.1 | Done |
| 2 | `tls`: live probe for hybrid key exchange | v0.1 | Done |
| 3 | Unified output, `.pqcignore`, `--fail-on`, i18n | v0.1 | Done |
| 4 | Fixtures and end-to-end tests | v0.1 | Done |
| 5 | Packaging, CI, release workflow, documentation | v0.1 | Done |
| 6 | SARIF, CBOM, `report` command | v0.2 (`report`: v0.4) | Done |
| 7 | Distribution channels and Brazil layer | GitHub Action: v0.3; crates.io: v0.4 | In part; the rest is next |

What was built outside these steps is in the [changelog](../CHANGELOG.md), and
what comes next, in order, is in the [roadmap](ROADMAP.md).

## Step 0: skeleton

- Rust project `scoras-pqc` (library `scoras_pqc` plus binary), `clap` for
  subcommands.
- Dependencies: `regex`, `walkdir`, `csv`, `serde`, `tokio`, `tokio-rustls`,
  `rustls` (provider `aws-lc-rs`), `webpki-roots`, `x509-parser`.
- `LICENSE` (Apache-2.0), `NOTICE`, license header in source files, `AGENTS.md`.
- Accept: `scoras-pqc version` builds and runs.

## Step 1: `scan`

- Rule engine in `src/scan/`: line rules with `unless` patterns, whole-file
  rules, redaction, parallel walk.
- Noise controls: the DES rule requires cipher context (a variable named `des`
  produces no finding); files under test paths go to the low-severity category
  `secret-in-test`.
- Accept: fixtures yield exactly the expected findings; a corpus of real
  repositories shows no false positives on variable names.

## Step 2: `tls`

- Offer of `X25519MLKEM768` first, multiple rounds, no session
  resumption, configurable concurrency and timeout, `--ca` and `--port`,
  invalid CSV lines skipped with a warning.
- Accept: against the local test servers, detects hybrid on one and classic on
  the other.

## Step 3: unified output

- Markdown, JSON, CSV, SVG writers; `--format` list; English and Portuguese
  (`--lang`, else locale, else English); `.pqcignore`; `--fail-on`.
- Accept: an ignored finding disappears; the rest remain.

## Step 4: tests

- Positive and negative fixtures per rule, including must-not-fire cases
  (variable `des`; token in a test file reported as low; secret read from an
  environment variable via `$(...)`).
- TLS tests with local servers, an expiring certificate, an untrusted CA, a
  closed port and a non-resolving host. CLI tests for formats, exit codes and
  `--fail-on`.
- Accept: `cargo test` green.

## Step 5: package v0.1

- README, installation, usage, NIST, architecture, AI agent and FAQ
  documentation; generated rule reference; link checker.
- `CONTRIBUTING`, `CODE_OF_CONDUCT`, `SECURITY`, `CHANGELOG`, issue and pull
  request templates, Dependabot.
- CI: fmt, clippy, tests on Linux/macOS/Windows, MSRV, static musl build,
  dogfood scan, `cargo-deny`. Release workflow with checksums and provenance.
- Accept: all gates green; tag `v0.1.0`.

## Step 6: SARIF, CBOM, `report`

- `output/sarif.rs`: SARIF 2.1.0, validated against the schema in a test. Goal:
  findings in the GitHub Security tab.
- `output/cbom.rs`: CycloneDX CBOM of cryptographic assets, validated against
  the schema. Write `docs/CBOM.md` (field mapping) before implementing.
- `scoras-pqc report --in <dir>`: merge `scan`, `tls` and `cert` results.
- Accept: SARIF imports in GitHub; CBOM validates.

## Step 7: distribution and Brazil layer

- Done: GitHub Action, crates.io, `cargo-binstall` metadata.
- To do: Homebrew tap, Scoop and winget manifests, container image.
- To do: Brazil section in reports and JSON, per [pt-BR/BRASIL-LGPD.md](pt-BR/BRASIL-LGPD.md),
  with the "guidance, not legal advice" caveat. Secondary to the core product.

## Do not do in this phase

Automatic migration (see the [roadmap](ROADMAP.md)); any cryptographic
primitive; any dependency on an external runtime (Python, OpenSSL); network
access in `scan`.
