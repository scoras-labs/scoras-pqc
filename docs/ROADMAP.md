# Roadmap

Short releases, each useful on its own. Every release states what it is and
what it is not. Dates are not promised; order is.

## v0.1: inventory and TLS (current)

- `scan`: 20 rules across quantum-vulnerable cryptography, secrets, hard-coded
  keys, weak algorithms, unauthenticated encryption, TLS/SSH configuration,
  weak randomness and post-quantum signals. Test paths downgraded to
  `secret-in-test`. Secrets redacted at the source.
- `tls`: browser-like probe offering `X25519MLKEM768` first; multiple rounds
  without resumption; CSV host lists with categories; certificate key,
  signature and expiry.
- Markdown (English, Portuguese), JSON, CSV and SVG output.
- `.pqcignore` and the `--fail-on` CI gate.
- Prebuilt binaries for Linux (static musl), macOS and Windows; CI on all three.
- Rule reference generated from the catalog; AI agent integrations; CI recipes.

## v0.2: enterprise formats and distribution

- **SARIF 2.1.0** output for GitHub code scanning, validated against the schema.
- **CBOM** (CycloneDX) cryptography bill of materials, validated against the
  schema; `docs/CBOM.md` describes the mapping first.
- `scoras-pqc report --in DIR` to merge `scan`, `tls` and `cert` results into
  one CBOM with a protocol, certificate and algorithm graph (done; an optional
  `--bom FILE` to add findings to an existing BOM is still open).
- Distribution: GitHub Action, Homebrew tap, Scoop and winget manifests,
  container image, `cargo-binstall` metadata, crates.io.
- Brazil section (LGPD, Resolução CMN 4.893/5.274) as a secondary report
  section and JSON field.

## v0.3: per-language depth

- Language-aware rules (Rust, Python, JS/TS, Go, Java, .NET) to reduce false
  positives and recognize library-specific APIs.
- User-defined rules in a TOML file, without recompiling.
- Optional integration with an external data-flow analyzer, when one is installed.
- Per-stack migration guides (text, not automation).
- MCP server exposing `scan` results to AI agents.

## v0.4: assisted migration, carefully

- Proposes a fix as a diff; never applies it on its own.
- Mandatory external validation: a fix is suggested only if it passes official
  test vectors or interoperates with an independent implementation. Passing
  local tests alone is not enough evidence for cryptographic code.
- Documented workflow for coding agents through `AGENTS.md`.
- Cryptographic changes always require human review.

## Out of scope

Reverse engineering of binaries, container images or mobile packages; writing
any new cryptography; any certification or seal. Scoras PQC never presents
itself as a certifier.

## Success signals

- Sub-minute scans of large monorepos.
- A low, measured false-positive rate, tracked through the fixture suite.
- SARIF and CBOM output that validate against their official schemas.
- Active issues and external contributions.
