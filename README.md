<!-- The project name "Scoras PQC" and binary "scoras-pqc" are the brand. Keep the
     Scoras name across the codebase, modules, output and docs. -->

<div align="center">

# Scoras PQC

**Post-quantum readiness for your code and your TLS endpoints. One Rust binary, zero runtime dependencies.**

[Install](docs/INSTALL.md) · [Design](docs/DESIGN.md) · [Roadmap](docs/ROADMAP.md) · [Português](docs/pt-BR/README.pt-BR.md)

Maintained by **Scoras Digital** · Apache-2.0

</div>

---

`scoras-pqc` finds where a codebase still depends on cryptography that a future
quantum computer — or an AI-assisted attack — could break (RSA, elliptic curves,
weak ciphers), and whether your TLS endpoints negotiate the hybrid post-quantum
key exchange `X25519MLKEM768`. It produces a prioritized human report,
machine-readable output for CI, a **SARIF** file for GitHub code scanning, and a
**CBOM** (CycloneDX Cryptography Bill of Materials).

It does **not** write or change cryptography. It inventories, probes, and
advises. It is a single statically-linked Rust binary: no Python, no OpenSSL to
install, same behavior on every Linux distro, macOS and Windows.

> Scoras PQC is not a certification, an audit, or a guarantee. For high-value
> data, have a cryptographer review the results.

## Why Rust, and why another tool

- **One static binary, zero runtime dependencies.** Built in Rust. The hybrid
  TLS probe is embedded (rustls + aws-lc-rs) — you do not need OpenSSL 3.5 or
  Python installed. A single `musl` build runs on any Linux distribution.
- **Code and TLS in one tool.** Static, read-only inventory of the repository,
  plus a live browser-like probe of the endpoints.
- **Enterprise-grade output.** Markdown, JSON, **SARIF** (GitHub Security tab)
  and **CBOM** (CycloneDX) — the formats auditors and banks actually ask for.
- **Honest by design.** Pattern-based detection with its limits stated in every
  report. Secrets are redacted. No "it migrates your code for you" promise.
- **Fast.** Concurrent scanning and probing; a large monorepo in under a minute.

## Quick start

```sh
# Rust users — install from source
cargo install --git https://github.com/scoras-labs/scoras-pqc

# or download a prebuilt binary for your OS from Releases (see docs/INSTALL.md)

scoras-pqc scan --root . --format md,json,sarif,cbom --out report
scoras-pqc tls  --hosts hosts.csv --out report --rounds 2
scoras-pqc scan --root . --fail-on high      # CI gate: exits 1 on a high finding
```

See **[docs/INSTALL.md](docs/INSTALL.md)** for every installation method
(prebuilt binaries, Homebrew, Scoop/winget, Docker, `cargo-binstall`, the GitHub
Action) and how to run it from inside coding agents (Claude Code, Codex, Cursor,
Gemini CLI) across operating systems.

## What it detects

**Static inventory (read-only, offline):** RSA, ECDH/X25519/DH, ECDSA/EdDSA/DSA
exposed to quantum attack; weak/legacy algorithms (RC4, DES, 3DES, ECB, MD5,
SHA-1 in security use); unauthenticated ciphers (CBC/CTR without MAC/AEAD);
"fake PQC" (a file names ML-KEM/ML-DSA but never encapsulates or signs);
hardcoded secrets, keys and nonces (redacted in output); TLS/SSH config that
blocks a PQC handshake or disables certificate verification; weak randomness near
key material.

**Live TLS probe (like a browser):** whether each endpoint negotiates
`X25519MLKEM768` or a classic group; certificate key/signature type and expiry.

## Output formats

| Format | File | For |
|---|---|---|
| Markdown | `report.md` | humans |
| JSON | `findings.json` | automation |
| SARIF 2.1.0 | `scoras-pqc.sarif` | GitHub code scanning |
| CBOM (CycloneDX) | `cbom.json` | auditors, enterprise, banks |
| SVG | `readiness.svg` | readiness chart per category |

## Scope

Scoras PQC inventories and advises. It does not reverse-engineer compiled
binaries or APKs, and it does not perform automatic migration in v1 (see the
[roadmap](docs/ROADMAP.md)). For deep semantic analysis, pair it with semgrep.

## Relationship to Scoras Quantum Safe

Scoras PQC is the open-source scanner — free, Apache-2.0, for everyone. **Scoras
Quantum Safe** is the commercial offering from Scoras Digital: inventory at
scale, implementation, cryptographer review, and support.

## License

Apache License 2.0 — Copyright © Scoras Tecnologia Digital LTDA. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Permissive: anyone may use it,
including inside closed/commercial products, keeping the attribution notices.
"Scoras" is a trademark of Scoras Tecnologia Digital LTDA and is not licensed for
use in the name or branding of derivative works.

## Maintainers

Developed and maintained by Scoras Digital. Contributions are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md).
