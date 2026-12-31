# Contributing to Scoras PQC

Thank you for your interest. Scoras PQC is developed and maintained by Scoras
Digital and released under the Apache License 2.0. Contributions of every size
are welcome: a false-positive report, a new rule, a translation fix, a doc
improvement.

Scoras PQC is developed with the help of AI coding agents. The person who signs
off a change is its author and is responsible for it.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Security issues go through [SECURITY.md](SECURITY.md), never a public issue.

## Ground rules

These are non-negotiable (see [AGENTS.md](AGENTS.md) and
[docs/DESIGN.md](docs/DESIGN.md)):

- **Never write cryptography.** No new cipher, KEM, hash or signature. Use only
  audited libraries (rustls, aws-lc-rs, RustCrypto).
- **`scan` is read-only and offline.** **`tls` is handshake-only**, to the hosts
  given.
- **No runtime dependency**: one binary, static on Linux (musl), with no Python
  and no system OpenSSL.
- **Secrets are redacted** in every output.
- **No automatic migration** of other people's code.
- **Never promise certainty**: the tool states that detection is
  pattern-based.

## Development setup

You need Rust 1.88 or newer and a C compiler (see
[docs/INSTALL.md](docs/INSTALL.md#build-prerequisites-per-operating-system)).

```sh
git clone https://github.com/scoras-labs/scoras-pqc
cd scoras-pqc
cargo build
cargo test
```

Before every commit, run the gates:

```sh
scripts/check.sh        # Linux, macOS (fmt, clippy, build, test; cargo-deny and cargo-audit if installed)
./scripts/check.ps1     # Windows PowerShell
```

The tests run offline. The TLS tests start local hybrid and classic servers in
process; no external host is contacted. To try the probe by hand:

```sh
cargo run --example tls_test_server -- --dir /tmp/pqc-ca
cargo run -- tls localhost:8443 localhost:8444 --ca /tmp/pqc-ca/ca.pem --rounds 1 --pause 0
```

## Project layout

| Path | Contents |
|---|---|
| `src/catalog.rs` | Rule metadata: severity, CWE, English and Portuguese text, NIST references |
| `catalog/algorithms.toml` | Algorithm catalog: aliases, quantum and classical status, replacements, deadlines, sources |
| `src/scan/` | File walk, line rules, whole-file rules, redaction |
| `src/tls/` | Target parsing, the probe, certificate description, TLS findings |
| `src/output/` | Markdown, JSON, CSV and SVG writers |
| `src/i18n.rs` | English and Portuguese message tables |
| `tests/fixtures/rules/<id>/` | Positive and negative fixtures for every rule |
| `corpus/` | Labelled corpus: synthetic projects with a label for every line reported, or that should be ([corpus/README.md](corpus/README.md)) |
| `docs/` | User documentation; `docs/RULES.md`, `docs/ALGORITHMS.md` and their Portuguese versions, and `docs/ACCURACY.md`, are generated |

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the pipelines and the
data model.

## Adding or changing a detection rule

1. Metadata in `src/catalog.rs` (both languages, CWE, NIST references).
2. Pattern in `src/scan/rules.rs` or `src/scan/file_rules.rs`, with an `unless`
   pattern for known-benign contexts and unit tests.
3. Fixtures: at least one `tests/fixtures/rules/<id>/positive*.<ext>` (must
   fire) and at least two `negative*.<ext>` (must not fire), each negative
   covering a different benign context, in file types the scanner reads, with
   synthetic values only. Optional `info*.<ext>` files must fire at info
   severity only (a use that is inventory, not a problem, such as a weak hash
   used as a checksum). `tests/rule_fixtures.rs` enforces all of this.
4. Regenerate the rule reference:
   `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.
5. Run the labelled corpus, `cargo test --test corpus -- --nocapture`. A
   finding that the change adds to a corpus project needs a label; a label is
   never changed to make the scanner agree
   ([corpus/README.md](corpus/README.md)). Then regenerate
   [docs/ACCURACY.md](docs/ACCURACY.md) with
   `SCORAS_PQC_BLESS=1 cargo test --test corpus`: its diff shows what the
   change found, lost or stopped reporting. The test fails if precision or
   recall falls more than two points below `corpus/baseline.toml`.
6. Scan a few real open-source repositories and check for new false positives.
   Describe what you tested in the pull request (how many repositories, which
   languages), without naming them or publishing findings about their code.

## Changing the algorithm catalog

`catalog/algorithms.toml` classifies algorithms; its header documents every
field.

1. Change a status, replacement or deadline only with an official source (a
   standard or a publication of the body that issues it). Add the source under
   `[sources]` with the date you consulted it, and cite it in `sources`.
2. Add an alias when a library or protocol spells a known algorithm
   differently. Aliases are compared ignoring case and every character that is
   not a letter or digit; the loader rejects duplicates within a primitive.
3. Regenerate the reference:
   `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.

## Changing output formats

- JSON: additive changes only within `schema_version` 1. Removing a field or
  changing its meaning requires a new schema version and a changelog entry.
  Declare every new field or enum value in `schemas/` in the same change:
  `tests/json_schema.rs` validates the reports with unknown fields forbidden
  and checks that the schema enums match the code.
- SARIF and CBOM must validate against the official schemas, with a test.
  `scripts/fetch-schemas.sh` downloads the official schemas (checksums
  pinned) into `target/official-schemas`; without them `tests/sarif.rs` and
  `tests/cbom.rs` skip the schema check locally, and CI runs them with
  `SCORAS_PQC_REQUIRE_SCHEMAS=1`. A new algorithm in the catalog needs a
  CycloneDX primitive in `src/output/cbom.rs` (a test enforces it) and a row
  in `docs/CBOM.md`.
- Escape untrusted content in every writer (Markdown cells, CSV formulas, XML).

## Translations

User-facing strings are in English. Brazilian Portuguese lives in
`src/i18n.rs` (reports and console), `src/catalog.rs` (rule text),
`catalog/algorithms.toml` (algorithm notes and replacements) and `docs/pt-BR/`. A missing translation is a compile error by design. New
languages are welcome: open an issue first to agree on the approach.

## Commits and pull requests

- One logical change per pull request; open an issue first for large changes.
- Write clear commit messages; justify any new dependency in the message.
- Sign off every commit (`git commit -s`) to certify the
  [Developer Certificate of Origin](https://developercertificate.org): you have
  the right to submit the work under Apache-2.0.
- Use your GitHub noreply address as the author of each commit and in its
  `Signed-off-by` line. GitHub shows it under Settings > Emails once "Keep my
  email addresses private" is on, in the form
  `ID+username@users.noreply.github.com`; set it with `git config user.email`.
  Both fields stay in the public history for good, so a commit that carries a
  work or personal address is not merged.
- If an AI coding agent helped, you are still the author: review the change,
  sign it off yourself and do not add `Co-Authored-By:` trailers for AI tools.
- Keep public text about the project: no names of companies, other
  organizations or individuals, no comparisons with other projects, and
  `example.com`-style hosts in examples (the full rule is in
  [AGENTS.md](AGENTS.md#public-content)).
- Update `CHANGELOG.md` under "Unreleased" for user-visible changes.
- When a change affects a report, regenerate the samples in `examples/reports/`
  with `scripts/sample-reports.sh` (local servers on 127.0.0.1 only) and
  commit them.
- CI must be green: fmt, clippy, tests on Linux, macOS and Windows, the minimum
  Rust version, the static Linux build, `cargo-deny` and `cargo-audit`.
- No `unsafe` code: the crate forbids it (`#![forbid(unsafe_code)]`).

## In scope and out of scope

Welcome: rules for more languages and configuration formats, false-positive
fixes, SARIF and CBOM output, packaging, performance, documentation and
translations.

Out of scope: implementing cryptography, automatic code migration, runtime
dependencies, network access in `scan`, and any form of certification.

## Trademark

The code is Apache-2.0. The "Scoras" name and logos are trademarks of Scoras
Tecnologia Digital LTDA and are not licensed for use in the name or branding of
forks or derivative products; see [assets/brand/README.md](assets/brand/README.md).
