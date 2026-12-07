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
One static Rust binary: read-only, offline, and aligned with NIST FIPS 203, 204, 205 and IR 8547.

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
- insecure TLS settings: certificate verification turned off, legacy protocol
  versions, and configuration that rules out the hybrid key exchange;
- weak randomness, and post-quantum claims with no real implementation behind
  them;
- the post-quantum cryptography you already use, so progress is visible too.

On live TLS endpoints, it connects the way a current browser does and reports
whether the server agrees on the hybrid `X25519MLKEM768` key exchange, along
with the certificate's key, signature algorithm and expiry. Every finding comes
with a migration priority, a remediation and the NIST reference behind it.

It is a scanner, not a cryptographic library: it never implements, changes or
"fixes" cryptography.

## Guarantees

| | |
|---|---|
| **Read-only** | `scan` never modifies, moves or deletes a file in the target. |
| **Offline** | `scan` never opens a network connection. CI proves it on every change: a syscall trace shows no network socket, and a run in a network namespace with no interfaces gives the same findings. |
| **Handshake only** | `tls` connects only to the hosts you give it, completes the TLS handshake and sends no application data. |
| **No telemetry** | No command reports usage, checks for updates or contacts any server other than the `tls` targets you name. |
| **Secrets redacted** | Reports show the file and line of a secret, never its value: not in Markdown, JSON, CSV or the terminal. |
| **No cryptography written** | Built on audited libraries: rustls with the aws-lc-rs provider. No primitive is implemented here. |
| **One binary** | No Python, no OpenSSL, no runtime to install. Static `musl` builds run on any Linux distribution. |
| **Honest output** | Every report states that detection is pattern-based, has false positives, and is not a certification or an audit. |

## Quick start

```sh
# Install from source (Rust 1.88+ and a C compiler; see docs/INSTALL.md for prebuilt binaries)
cargo install --locked --git https://github.com/scoras-labs/scoras-pqc

# Inventory a repository (read-only, offline)
scoras-pqc scan --root . --out report

# Probe TLS endpoints like a browser (handshake only)
scoras-pqc tls example.com example.org:8443 --out report

# Gate a CI pipeline: exit 1 when a high-priority finding exists
scoras-pqc scan --root . --fail-on high

# On an existing code base: accept today's findings, then fail only on new ones
scoras-pqc scan --root . --write-baseline pqc-baseline.json
scoras-pqc scan --root . --baseline pqc-baseline.json --fail-on high
```

Try it on the bundled demo project:

```text
$ scoras-pqc scan --root examples/demo-app --out report
Scoras PQC 0.1.0 · scan examples/demo-app
  high    ecdh-dh                     config/nginx.conf:5  ssl_ecdh_curve X25519:prime256v1;
  high    ecdh-dh                     src/pqc_ready.py:5  return x25519.X25519PrivateKey.generate()
  high    rsa                         src/session.py:9  server_key = rsa.generate_private_key(public_exponent=65537, ...
  high    ecdh-dh                     src/session.py:13  return private_key.exchange(ec.ECDH(), peer_public_key)
  high    hardcoded-secret            src/session.py:30  PAYMENTS_API_KEY = [REDACTED]
  high    ecb-mode                    src/session.py:20  return AES.new(key, AES.MODE_ECB).encrypt(data)
  high    tls-verification-disabled   src/session.py:27  return requests.get(url, verify=False, timeout=10)
  medium  pqc-blocked-by-config       config/nginx.conf:5  ssl_ecdh_curve X25519:prime256v1;
  medium  weak-hash                   src/session.py:17  return hashlib.md5(password.encode()).hexdigest()
  medium  fake-pqc                    src/pqc_ready.py  names a post-quantum algorithm but has no encapsulation, ...
  medium  tls-legacy-version          config/nginx.conf:3  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  medium  weak-randomness             src/session.py:23  session_token = "".join(random.choice("abcdef0123456789") ...
  low     hardcoded-secret            tests/test_session.py:2  TEST_TOKEN = [REDACTED]
  info    pqc-adoption                config/nginx-pq.conf:5  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
5 files scanned, 0 skipped, 0 excluded by the ignore file; 15 findings (0 suppressed) in 0.03s
```

(One line, an `import` of `x25519`, is omitted above for width.)

The full reports generated from that run, and from a TLS probe of a local
hybrid and a local classic server, are in [`examples/reports/`](examples/reports/):
[report.md](examples/reports/report.md) ·
[findings.json](examples/reports/findings.json) ·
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
        B --> C[Line rules<br/>18 detectors]
        B --> D[Whole-file rules<br/>fake PQC, CBC/CTR without MAC]
        C --> E[Redact secrets<br/>downgrade test paths]
        D --> E
        E --> F[.pqcignore]
    end
    subgraph TLS["scoras-pqc tls (handshake only)"]
        direction TB
        G[Hosts or CSV] --> H[Browser-like ClientHello<br/>X25519MLKEM768 first]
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
| Quantum-vulnerable cryptography | `rsa`, `ecdh-dh`, `ecdsa-eddsa-dsa`, `tls-no-hybrid-kex` | High |
| Secrets (always redacted) | `private-key-block`, `aws-access-key-id`, `secret-in-config`, `hardcoded-secret` | High |
| Hard-coded keys and nonces | `hardcoded-key-or-nonce`, `hardcoded-key-bytes` | High |
| Weak or legacy algorithms | `weak-cipher`, `ecb-mode`, `weak-hash` | High |
| TLS and SSH configuration | `tls-verification-disabled`, `curl-insecure`, `tls-legacy-version`, `pqc-blocked-by-config` | High |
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
| `scan` | `findings.json` | JSON, `schema_version` 1 | Automation, dashboards |
| `scan` | `findings.csv` | CSV (formula-safe) | Spreadsheets |
| `tls` | `tls-report.md` | Markdown | People |
| `tls` | `tls.json` | JSON, every round and endpoint | Automation |
| `tls` | `tls-measurements.csv` | CSV, one row per handshake | Spreadsheets |
| `tls` | `readiness.svg` | SVG chart per category | Slides, reports |

Choose formats with `--format md,json,csv[,svg]` and the language with
`--lang en|pt` (default: from `LANG`, else English).

## Use in CI

```yaml
# .github/workflows/pqc.yml
name: post-quantum readiness
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scoras-pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo install --locked --git https://github.com/scoras-labs/scoras-pqc
      - run: scoras-pqc scan --root . --out pqc-report --fail-on high
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: pqc-report
          path: pqc-report/
```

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

- Detection is pattern-based. It finds what is written, not what runs: it does
  not follow data flow, and it reports false positives. Pair it with a
  semantic (data-flow) analysis tool for depth.
- `scan` reads source and configuration files; it does not analyse compiled
  binaries, container images or mobile packages.
- `tls` reports what an endpoint negotiates with a browser-like client. A server
  may support more than it negotiates, and results can vary across a fleet
  behind one name.
- It is not a certification, an audit or a compliance attestation. For
  high-value data, have a cryptographer review the results.

## Documentation

| Document | Contents |
|---|---|
| [INSTALL](docs/INSTALL.md) | Prebuilt binaries, building from source on Linux, macOS and Windows |
| [USAGE](docs/USAGE.md) | Every command and flag, `.pqcignore`, `.scoras-pqc.toml`, output files, CI recipes |
| [RULES](docs/RULES.md) | All 24 rules with severity, CWE, remediation and references |
| [ALGORITHMS](docs/ALGORITHMS.md) | The algorithm catalog: aliases (JOSE included), quantum and classical status, replacements, deadlines and sources |
| [NIST](docs/NIST.md) | Standards, timelines and how each rule maps to them |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Pipelines, module map, data model and design decisions |
| [AI-AGENTS](docs/AI-AGENTS.md) | Using Scoras PQC from Claude Code, Codex, Gemini CLI, Cursor, Qwen Code and others |
| [FAQ](docs/FAQ.md) | Common questions |
| [ROADMAP](docs/ROADMAP.md) | What comes next: SARIF, CBOM, packages, per-language depth |
| [Português](docs/pt-BR/README.pt-BR.md) | Documentação em português, incluindo as [regras](docs/pt-BR/REGRAS.md), o [catálogo de algoritmos](docs/pt-BR/ALGORITMOS.md) e a [nota sobre LGPD](docs/pt-BR/BRASIL-LGPD.md) |

## Contributing

Contributions are welcome: new detection rules (with positive and negative
fixtures), false-positive fixes, translations and documentation. Read
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
To report a vulnerability in Scoras PQC itself, follow [SECURITY.md](SECURITY.md).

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
