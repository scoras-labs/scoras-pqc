# Contributing to Scoras PQC

Thanks for your interest. Scoras PQC is maintained by Scoras Digital and released
under Apache-2.0. The project is Rust-first and English-first.

## Ground rules

- **We never write cryptography.** Contributions implementing a cipher, KEM, hash
  or signature will be declined. Use audited libraries.
- **The scanner is read-only and offline.** The TLS probe only performs a
  handshake against hosts you pass, like a browser.
- **No automatic migration** of other people's code is accepted into the tool.
- Detection rules ship with positive and negative test fixtures.
- Keep `cargo build`, `cargo test`, `cargo clippy` and `cargo fmt --check` green.
- User-facing strings in English; Portuguese translations live under `docs/pt-BR/`
  and the `i18n` module.

## How to contribute

1. Open an issue describing the change before a large PR.
2. Fork, branch, commit with clear messages, open a PR.
3. For a new detection rule, include fixtures and update the docs.

## Developer Certificate of Origin

By contributing you certify the DCO (https://developercertificate.org): you have
the right to submit the work under Apache-2.0. Sign commits with `git commit -s`.

## In scope / out of scope

Welcome: new-language rules, output formats (SARIF/CBOM), false-positive fixes,
performance, docs and translations. Out of scope: writing crypto, automatic code
migration, heavy runtime dependencies.
