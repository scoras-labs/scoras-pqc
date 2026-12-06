# Scoras PQC — roadmap

Short releases, each shippable and useful on its own. Ship early, stay honest:
every release states what it is and what it is not.

## v0.1 — Inventory + TLS (the base)

Unify cripto-check and termometro into one Rust binary with clean output.

- CLI with `scan`, `tls`, `version`.
- `scan`: all current rules, with the two noise fixes — the DES rule must require
  cipher context (not match a variable named `des`); files under `tests/`,
  `test/`, `spec/`, `__tests__/` or named `test_*`/`*.test.*`/`*.spec.*` go to a
  **low**-severity category (`secret-in-test`), not high.
- `tls`: the probe as a subcommand, standardized output.
- Markdown and JSON output. `.pqcignore`.
- Apache-2.0, English README, `NOTICE`, `CONTRIBUTING`, CI (build + test +
  clippy + fmt).
- Goal: someone clones, `cargo build`, runs it on their repos, understands the
  result unaided.

## v0.2 — Enterprise-ready

The formats that open doors in banks and CI.

- **SARIF** output (GitHub code scanning).
- **CBOM** output (CycloneDX) — write `docs/CBOM.md` first.
- `--fail-on high|medium` CI gate (exit 1).
- `scoras-pqc report` merging scan + tls.
- Prebuilt binaries for Linux (musl x86_64/aarch64), macOS universal, Windows.
- `scoras-pqc-action` GitHub Action; Homebrew tap; Scoop bucket.
- Brazil mapping (LGPD, CMN 5.274) as a secondary report section.

## v0.3 — Per-language depth

Lower false positives, broader coverage.

- Language-specific rules (Rust, Python, JS/TS, Go, Java, .NET), loaded by the
  files found.
- External rules file (TOML) users extend without recompiling.
- Optional semgrep integration for semantic analysis when installed.
- Per-stack migration guides (text, not automation).

## v0.4 — Assisted migration (carefully)

- Proposes a fix diff; never applies on its own.
- Mandatory external validation: a fix is suggested only if it passes an official
  test vector or interop with OpenSSL / an independent implementation. This is
  the lesson of arXiv:2512.12989 (local-success illusion).
- Documented integration with coding-agent workflows via `AGENTS.md`.
- Always explicit: crypto changes require human review.

## Out of scope (for now)

Binary/APK reverse engineering; writing any new cryptography; any certification
or seal. Scoras PQC never presents itself as a certifier.

## Success signals

- Sub-minute scans on a large monorepo.
- A low, measured false-positive rate, tracked through the fixture suite.
- SARIF and CBOM output that validate against their official schemas.
- Active issues and external contributions.
