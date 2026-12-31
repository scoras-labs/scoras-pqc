# Roadmap

Short releases, each useful on its own. The first part says what each release
brought, and the second what comes next. Neither dates nor version numbers are
promised for what comes next; order is. The [changelog](../CHANGELOG.md) has
the details of every release.

## Released

### v0.1 and v0.2: inventory, TLS and enterprise formats

0.1.0 was not published on its own; its work came out in 0.2.0.

- `scan`: rules for quantum-vulnerable cryptography, secrets, hard-coded keys,
  weak algorithms, unauthenticated encryption, TLS and SSH configuration, weak
  randomness and post-quantum signals. Secrets redacted at the source.
- `tls`: probe offering `X25519MLKEM768` first; multiple rounds without
  resumption; CSV host lists with categories; certificate key, signature and
  expiry.
- `cert`: certificate and key files of any name, described by their content.
- Syntax trees for Python, JavaScript, TypeScript and Go; keys and certificates
  read by a parser for their format.
- Markdown (English, Portuguese), JSON, CSV and SVG, plus **SARIF 2.1.0** and
  the **CycloneDX CBOM**, both validated against their official schemas.
- `.pqcignore`, inline suppressions, baselines, `.scoras-pqc.toml` and the
  `--fail-on` CI gate.
- Prebuilt binaries for Linux (static musl), macOS and Windows; AI agent
  integrations; CI recipes.

### v0.3: measured accuracy

- A labelled corpus, and [ACCURACY.md](ACCURACY.md) with the precision and
  recall measured on it.
- Parsers for nginx, Apache httpd, HAProxy, OpenSSL and OpenSSH configuration.
- The GitHub Action.

### v0.4: one inventory out of many runs

- `report`: merges `scan`, `tls` and `cert` results into one CBOM with a
  protocol, certificate and algorithm graph.
- `ssh`: the key exchange, host key and cipher algorithms a server offers.
- Policy profiles (`--policy`): transition dates per framework, for information
  only; they never change the severity or the exit code.
- In the CBOM: how each asset was found, with what confidence and in which
  context, and the object identifier of its algorithm.

## Next

In this order:

1. **Distribution**: publication on crates.io (the metadata is ready, for
   `cargo-binstall` too), a Homebrew tap, Scoop and winget manifests, and a
   container image.
2. **A more complete `report`**: include the results of `ssh`, which are skipped
   today, and an optional `--bom FILE` to add findings to an existing BOM.
3. **Brazil section** (LGPD, Resolução CMN 4.893/5.274) as a secondary report
   section and JSON field. Today it is a [document](pt-BR/BRASIL-LGPD.md) only.
4. **Per-language depth**: syntax trees for more languages (Rust, Java, .NET),
   to reduce false positives and recognize library-specific APIs.
5. **User-defined rules** in a TOML file, without recompiling.
6. **Optional integration with an external data-flow analyzer**, when one is
   installed.
7. **Per-stack migration guides** (text, not automation).
8. **MCP server** exposing `scan` results to AI agents.

## Later: assisted migration, carefully

No release so far proposes or changes code. When one does:

- It proposes a fix as a diff; it never applies it on its own.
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
- A low, measured false-positive rate, tracked through the fixture suite and
  the labelled corpus.
- SARIF and CBOM output that validate against their official schemas.
- Active issues and external contributions.
