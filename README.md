<div align="center">

<h1>
  <a href="https://scoras.com.br">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/brand/readme-banner-dark.png">
      <img src="assets/brand/readme-banner-light.png" alt="Scoras PQC, by Scoras Digital: cryptographic inventory and post-quantum readiness for code, configuration and TLS endpoints" width="100%">
    </picture>
  </a>
</h1>

**Cryptographic inventory and post-quantum readiness** for source code,
configuration files and live TLS endpoints.<br>
One Rust binary, with no Python or OpenSSL to install; static on Linux (musl).<br>
Read-only: `scan` and `cert` work offline, and `tls` and `ssh` connect only to the hosts you give them.<br>
Aligned with NIST FIPS 203, 204, 205 and IR 8547.

[![CI](https://github.com/scoras-labs/scoras-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/scoras-labs/scoras-pqc/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-4400A5.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-4400A5.svg?logo=rust)](https://www.rust-lang.org)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-4400A5.svg)](docs/INSTALL.md)
[![NIST](https://img.shields.io/badge/NIST-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205%20%C2%B7%20IR%208547-4400A5.svg)](docs/NIST.md)

[Quick start](#quick-start) ·
[Install](docs/INSTALL.md) ·
[Usage](docs/USAGE.md) ·
[Rules](docs/RULES.md) ·
[Algorithms](docs/ALGORITHMS.md) ·
[NIST alignment](docs/NIST.md) ·
[AI coding agents](docs/AI-AGENTS.md) ·
[Architecture](docs/ARCHITECTURE.md) ·
[Português](docs/pt-BR/README.pt-BR.md)

</div>

---

> **Status:** this is a new project, at version 0.x. Command-line flags may change
> between minor versions, and no cryptographer has reviewed it independently yet.

A cryptographically relevant quantum computer will break RSA, elliptic-curve
cryptography and Diffie-Hellman. Traffic recorded today can be decrypted then
("harvest now, decrypt later"), which is why NIST IR 8547 deprecates these
algorithms after 2030 and disallows them after 2035, and why ML-KEM (FIPS 203)
and the hybrid key exchange `X25519MLKEM768` are already deployed in browsers,
CDNs and TLS libraries.

**Scoras PQC tells you where you stand.** In a source tree, it finds:

- quantum-vulnerable public-key cryptography: RSA, elliptic curves and
  Diffie-Hellman, in code and in server configuration;
- weak or legacy ciphers, modes and hashes: DES and 3DES, RC4, ECB, MD5, SHA-1,
  and CBC or CTR encryption without a MAC;
- hard-coded secrets, private keys, cloud access keys, keys and nonces;
- certificates and keys stored in files or written into code and
  configuration (PEM, DER, JSON Web Keys, OpenSSH), with their real algorithm,
  key size or curve, a certificate's subject, issuer and validity, and when it
  outlives the NIST deadlines;
- insecure TLS settings: certificate verification turned off, legacy protocol
  versions, and configuration that rules out the hybrid key exchange;
- weak randomness, and post-quantum claims with no real implementation behind
  them;
- the post-quantum cryptography you already use, so progress is visible too.

On live TLS endpoints, it offers `X25519MLKEM768`, the hybrid key exchange that
current browsers offer, and reports what the server negotiates, along with the
certificate's key, signature algorithm and expiry. Every finding comes with a
migration priority, a remediation and the NIST reference behind it.

It is a scanner, not a cryptographic library: it never implements, changes or
"fixes" cryptography.

## Guarantees

| | |
|---|---|
| **Read-only** | `scan` and `cert` never modify, move or delete a file they read. |
| **Offline** | `scan` and `cert` never open a network connection. CI proves it on every change: a syscall trace shows no network socket, and a run in a network namespace with no interfaces gives the same findings. |
| **Handshake only** | `tls` connects only to the hosts you give it, completes the TLS handshake and sends no application data. `ssh` connects only to the hosts you give it, sends its identification line, reads the algorithms the server offers and closes: no key exchange, no authentication. |
| **No telemetry** | No command reports usage, checks for updates or contacts any server other than the `tls` and `ssh` targets you name. |
| **Secrets redacted** | Reports show the file and line of a secret, not its value. A value that a rule recognizes is always dropped, and so are other quoted values that look like a password or a generated key. A secret that looks like neither can still appear on the line of another finding, so treat reports as sensitive. |
| **No cryptography written** | Built on audited libraries: rustls with the aws-lc-rs provider. No primitive is implemented here. |
| **One binary** | No Python, no OpenSSL, no runtime to install. Static `musl` builds run on any Linux distribution. |
| **Honest output** | Every report states that detection is pattern-based, has false positives, and is not a certification or an audit. |

## Quick start

```sh
# Install from source (Rust 1.88+ and a C compiler; see docs/INSTALL.md for prebuilt binaries)
cargo install --locked --git https://github.com/scoras-labs/scoras-pqc

# Inventory a repository (read-only, offline)
scoras-pqc scan --root . --out report

# Probe TLS endpoints for the hybrid key exchange X25519MLKEM768 (handshake only)
scoras-pqc tls example.com example.org:8443 --out report

# Read the key exchange algorithms SSH servers offer (no key exchange, no authentication)
scoras-pqc ssh bastion.example.com --out report

# Describe certificate and key files: algorithm, size, signature, issuer, validity
scoras-pqc cert server.crt jwks.json

# Merge the JSON of earlier scan, tls and cert runs into one CBOM (read-only, offline)
scoras-pqc report --in results --out report

# Gate a CI pipeline: exit 1 when a high-priority finding exists
scoras-pqc scan --root . --fail-on high

# On an existing code base: accept today's findings, then fail only on new ones
scoras-pqc scan --root . --write-baseline pqc-baseline.json
scoras-pqc scan --root . --baseline pqc-baseline.json --fail-on high
```

Try it on the bundled demo project:

```text
$ scoras-pqc scan --root examples/demo-app --out report --summary
Scoras PQC 0.4.0 · scan examples/demo-app
Summary
  16 finding(s): high 8, medium 6, low 1, info 1
  15 in production code; 1 outside it (test, vendored, generated, documentation, example), not gated by default
  7 algorithm(s): 3 quantum-vulnerable, 1 weakened, 1 hybrid, 0 post-quantum, 2 other
Top priorities (production code)
  1. high    ecdh-dh                     config/nginx.conf:5
  2. high    ecdh-dh                     src/pqc_ready.py:2
  3. high    ecdh-dh                     src/pqc_ready.py:5
  4. high    rsa                         src/session.py:9
  5. high    ecdh-dh                     src/session.py:13
5 files scanned, 0 skipped, 0 excluded by the ignore file; 16 findings (0 suppressed) in 0.03s
```

Without `--summary`, the full list of findings follows the summary, highest
priority first.

The full reports generated from that run, and from a TLS probe of a local
hybrid and a local classic server, are in [`examples/reports/`](examples/reports/):
[report.md](examples/reports/report.md) ·
[findings.json](examples/reports/findings.json) ·
[findings.sarif](examples/reports/findings.sarif) ·
[cbom.cdx.json](examples/reports/cbom.cdx.json) ·
[tls-report.md](examples/reports/tls-report.md) ·
[readiness.svg](examples/reports/readiness.svg).

<div align="center">
  <img src="examples/reports/readiness.svg" alt="Readiness chart: share of endpoints with hybrid post-quantum key exchange per category" width="640">
</div>

## How it works

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#4400A5', 'primaryTextColor': '#FFFFFF', 'primaryBorderColor': '#4400A5', 'lineColor': '#8F66C9', 'clusterBkg': '#F4F0FA', 'clusterBorder': '#4400A5', 'titleColor': '#4400A5', 'edgeLabelBackground': '#4400A5'}}}%%
flowchart LR
    subgraph SCAN["scoras-pqc scan (read-only, offline)"]
        direction TB
        A[Source tree] --> B[Walk and classify<br/>skip vendored, binary, large files]
        B --> C[Line rules<br/>19 detectors]
        B --> D[Whole-file rules<br/>fake PQC, CBC/CTR without MAC]
        C --> S[Syntax tree<br/>Python, JavaScript, TypeScript, Go]
        C -->|other files| E[Redact secrets<br/>downgrade test paths]
        S --> E
        D --> E
        E --> F[.pqcignore]
    end
    subgraph TLS["scoras-pqc tls (handshake only)"]
        direction TB
        G[Hosts or CSV] --> H[ClientHello offers<br/>X25519MLKEM768 first]
        H --> I[Negotiated group, TLS version,<br/>certificate key and expiry]
        I --> J[Hybrid only if every<br/>round negotiated it]
    end
    F --> K[Findings<br/>severity = migration priority]
    J --> K
    K --> L[report.md · findings.json · findings.csv<br/>tls-report.md · tls.json · readiness.svg]
    K --> M{"--fail-on"}
    M -->|finding at or above level| N[exit 1]
    M -->|otherwise| O[exit 0]
```

The complete pipelines, module map and data model are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## What it detects

| Category | Rules | Highest severity |
|---|---|---|
| Quantum-vulnerable cryptography | `rsa`, `ecdh-dh`, `ecdsa-eddsa-dsa`, `classical-certificate`, `classical-public-key`, `tls-no-hybrid-kex` | High |
| Secrets (always redacted) | `private-key-block`, `aws-access-key-id`, `secret-in-config`, `hardcoded-secret` | High |
| Hard-coded keys and nonces | `hardcoded-key-or-nonce`, `hardcoded-key-bytes` | High |
| Weak or legacy algorithms | `weak-cipher`, `ecb-mode`, `weak-hash` | High |
| TLS and SSH configuration | `tls-verification-disabled`, `curl-insecure`, `ssh-host-key-verification-disabled`, `tls-legacy-version`, `pqc-blocked-by-config` | High |
| Unauthenticated encryption | `cbc-ctr-without-mac` | Medium |
| Unverified post-quantum claims | `fake-pqc` | Medium |
| Weak randomness | `weak-randomness` | Medium |
| TLS endpoint operations | `tls-certificate-expiring`, `tls-unreachable` | Medium |
| Post-quantum signals | `pqc-adoption`, `tls-hybrid-kex` | Info |

Severity is **migration priority**, not exploitability: within each level, key
establishment exposed to harvest-now-decrypt-later comes first. Secrets in test
paths are reported with low severity. Every rule, with its CWE, remediation,
NIST references and test fixtures, is documented in
[docs/RULES.md](docs/RULES.md).

## NIST alignment

| Standard | Status | How Scoras PQC uses it |
|---|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ML-KEM | Final (2024) | Target for key establishment; ML-KEM-768 recommended by default. |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA | Final (2024) | Target for signatures; ML-DSA certificates recognized by the TLS probe. |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) SLH-DSA | Final (2024) | Hash-based signature alternative; recognized by the TLS probe. |
| [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) Transition | Final (2026) | Deprecated after 2030, disallowed after 2035: the dates behind every quantum-vulnerable finding. |
| [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) KEMs | Final (2025) | Hybrid key establishment guidance cited in remediations. |
| [SP 800-131A](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) Transitions | Rev. 2 final, Rev. 3 draft | Basis for the weak-algorithm rules (DES/3DES, SHA-1, ECB). |

Details, dates and the rule-by-rule mapping: [docs/NIST.md](docs/NIST.md).

## Output

| Command | File | Format | Use |
|---|---|---|---|
| `scan` | `report.md` | Markdown, English or Portuguese | People |
| `scan` | `findings.json` | JSON, `schema_version` 1 ([schema](schemas/findings.schema.json)) | Automation, dashboards |
| `scan` | `findings.csv` | CSV (formula-safe) | Spreadsheets |
| `scan` | `findings.sarif` | SARIF 2.1.0 (`--format sarif`) | Code scanning |
| `scan` | `cbom.cdx.json` | CycloneDX 1.6 or 1.7 CBOM (`--format cbom`, [mapping](docs/CBOM.md)) | Cryptographic inventory for supply-chain tools |
| `tls` | `tls-report.md` | Markdown | People |
| `tls` | `tls.json` | JSON, every round and endpoint ([schema](schemas/tls.schema.json)) | Automation |
| `tls` | `tls-measurements.csv` | CSV, one row per handshake | Spreadsheets |
| `tls` | `readiness.svg` | SVG chart per category | Slides, reports |
| `ssh` | `ssh-report.md` | Markdown | People |
| `ssh` | `ssh.json` | JSON, every endpoint and what it offers ([schema](schemas/ssh.schema.json)) | Automation |
| `ssh` | `ssh-endpoints.csv` | CSV, one row per endpoint | Spreadsheets |
| `ssh` | `ssh.cdx.json` | CycloneDX CBOM (`--format cbom`) | Cryptographic inventory |

Choose formats with `--format md,json,csv[,svg]` and the language with
`--lang en|pt` (default: from `LANG`, else English).

## Use in CI

```yaml
# .github/workflows/pqc.yml
name: post-quantum readiness
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # findings in code scanning
jobs:
  scoras-pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: scoras-labs/scoras-pqc@v0.4.0
        with:
          fail-on: high
```

The action installs the prebuilt release (checksum verified), runs `scan`,
uploads the SARIF to code scanning and adds the report to the job summary; its
inputs are in [docs/USAGE.md](docs/USAGE.md#continuous-integration).
GitLab CI, Azure Pipelines and pre-commit examples are in
[`examples/ci/`](examples/ci/) and [docs/USAGE.md](docs/USAGE.md#continuous-integration).

## Use with AI coding agents

Scoras PQC is a plain CLI with stable JSON output, so any coding agent can run
it and act on the result. Ready-made instructions for each harness:

| Harness | File it reads | Provided in this repository |
|---|---|---|
| Claude Code | `CLAUDE.md`, `.claude/skills/` | [Skill](integrations/claude-code/skills/scoras-pqc/SKILL.md) |
| OpenAI Codex CLI | `AGENTS.md` | [Snippet](integrations/AGENTS-snippet.md) |
| Gemini CLI, Antigravity | `GEMINI.md` / `AGENTS.md` | [Snippet](integrations/AGENTS-snippet.md) |
| Cursor | `.cursor/rules/*.mdc` | [Rule](integrations/cursor/scoras-pqc.mdc) |
| Qwen Code | `QWEN.md` | [Snippet](integrations/AGENTS-snippet.md) |
| GitHub Copilot, Kimi Code, Devin, OpenCode, Windsurf, Aider | `AGENTS.md` or their own rules file | [Snippet](integrations/AGENTS-snippet.md) |

Models such as DeepSeek, Qwen, Kimi or Gemini run inside these harnesses; the
instructions are model-independent. Setup per harness, safety notes and prompts:
[docs/AI-AGENTS.md](docs/AI-AGENTS.md).

## Ignoring findings

Create `.pqcignore` (or `.scoras-pqcignore`) at the scan root:

```gitignore
# Directories and globs are not read at all
vendor/
*.min.js
/legacy/**/*.c

# Drop one rule everywhere, or only under a path
rule:weak-hash
rule:weak-randomness tests/**

# Drop the findings on one line
src/cache.py:42
```

Suppressed files and findings are always counted in the report, so an ignore
file can never hide results silently. A single line can also be suppressed
in the code with a mandatory reason and an optional expiry date:
`# scoras-pqc: ignore[weak-hash] reason="..." until=2027-06-30`. Inside a Git
repository, files that
`.gitignore` excludes are not scanned; `--no-gitignore` scans them too. See
[docs/USAGE.md](docs/USAGE.md#ignoring-findings-pqcignore).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (no finding at or above `--fail-on`, or no `--fail-on`) |
| `1` | At least one finding at or above the `--fail-on` level (for `scan`, in production code unless `--fail-on-all-contexts`) |
| `2` | Execution failure: unreadable or unparsable input, unwritable output, or no TLS endpoint reachable. Takes precedence over `1` |
| `3` | Invalid arguments: unknown flag or value, bad target, `svg` with `scan`, no target for `tls` |

## Limitations

- Detection is pattern-based. In Python, JavaScript, TypeScript and Go, calls
  to the main cryptographic libraries are also resolved from the syntax tree,
  and names in comments and in text (sentences, regular expressions) are ignored; in the other languages and in configuration files, names in comments are ignored; keys and certificates are parsed. It finds what is written, not what runs: it does not follow data
  flow, and it reports false positives. Pair it with a semantic (data-flow)
  analysis tool for depth.
- On the `holdout` set of the labelled corpus, `scan` has 94% precision and 83%
  recall. The sample is small: 6 synthetic projects with 64 files, written and
  labelled by the maintainers, so the result on other code may be different.
  `weak-hash` is the rule with the most false positives there (55% precision).
  [docs/ACCURACY.md](docs/ACCURACY.md) has the numbers by rule and language, and
  every line the scanner gets wrong.
- `scan` reads source, configuration, key and certificate files; it does not analyse compiled
  binaries, container images or mobile packages.
- `tls` reports what an endpoint negotiates with this probe. The probe does not
  reproduce the full ClientHello of a browser (extensions and cipher suites
  differ), so a server may answer a real browser differently. A server may also
  support more than it negotiates, and results can vary across a fleet behind
  one name.
- It is not a certification, an audit or a compliance attestation. For
  high-value data, have a cryptographer review the results.

## Documentation

| Document | Contents |
|---|---|
| [INSTALL](docs/INSTALL.md) | Prebuilt binaries, building from source on Linux, macOS and Windows |
| [USAGE](docs/USAGE.md) | Every command and flag, `.pqcignore`, `.scoras-pqc.toml`, output files, CI recipes |
| [RULES](docs/RULES.md) | All 30 rules with severity, CWE, remediation and references |
| [ALGORITHMS](docs/ALGORITHMS.md) | The algorithm catalog: aliases (JOSE included), quantum and classical status, replacements, deadlines and sources |
| [ACCURACY](docs/ACCURACY.md) | Precision and recall on the labelled corpus, by rule and language, and every line the scanner gets wrong there |
| [POLICY](docs/POLICY.md) | Policy profiles (`--policy`): transition dates per framework, with the official source and the day it was read |
| [NIST](docs/NIST.md) | Standards, timelines and how each rule maps to them |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Pipelines, module map, data model and design decisions |
| [AI-AGENTS](docs/AI-AGENTS.md) | Using Scoras PQC from Claude Code, Codex, Gemini CLI, Cursor, Qwen Code and others |
| [FAQ](docs/FAQ.md) | Common questions |
| [CBOM](docs/CBOM.md) | How findings map to the CycloneDX cryptography bill of materials |
| [ROADMAP](docs/ROADMAP.md) | What each release brought, and what comes next |
| [Português](docs/pt-BR/README.pt-BR.md) | Documentação em português, incluindo as [regras](docs/pt-BR/REGRAS.md), o [catálogo de algoritmos](docs/pt-BR/ALGORITMOS.md) e a [nota sobre LGPD](docs/pt-BR/BRASIL-LGPD.md) |

## Contributing

Contributions are welcome: new detection rules (with positive and negative
fixtures), false-positive fixes, translations and documentation. Read
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
To report a vulnerability in Scoras PQC itself, follow [SECURITY.md](SECURITY.md).

Scoras PQC is developed with the help of AI coding agents. The person who signs
off a change is its author and is responsible for it.

## License and trademark

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright © 2026
Scoras Tecnologia Digital LTDA. See [NOTICE](NOTICE).

"Scoras" is a trademark of Scoras Tecnologia Digital LTDA. The license does not
grant permission to use the Scoras name or logos in the name or branding of
derivative works; see [assets/brand/README.md](assets/brand/README.md).

---

<div align="center">
  <a href="https://scoras.com.br">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/brand/scoras-digital-logo-dark.png">
      <img src="assets/brand/scoras-digital-logo-light.png" alt="Scoras Digital" width="80">
    </picture>
  </a>
  <br>
  <sub>Developed and maintained by <b>Scoras Digital</b>.</sub>
</div>
