---
name: scoras-pqc
description: Checks a codebase or TLS endpoints for post-quantum readiness with the Scoras PQC scanner (scoras-pqc), then explains and prioritizes the findings and proposes migrations to NIST ML-KEM, ML-DSA and SLH-DSA. Use when the user asks about post-quantum cryptography, PQC readiness, quantum-safe migration, harvest-now-decrypt-later risk, RSA/ECC/Diffie-Hellman inventory, weak crypto, X25519MLKEM768, NIST IR 8547 or FIPS 203/204/205, or wants a crypto inventory of a repository or a TLS host.
---

# Scoras PQC

Scoras PQC (`scoras-pqc`) is a read-only, offline scanner for quantum-vulnerable
and weak cryptography in source trees, plus a handshake-only TLS probe that
checks whether endpoints negotiate the hybrid post-quantum key exchange
`X25519MLKEM768`. Project: https://github.com/scoras-labs/scoras-pqc

## 1. Make sure the binary is available

Run `scoras-pqc version`. If it is missing, tell the user and offer one of:

- `cargo install --locked --git https://github.com/scoras-labs/scoras-pqc`
  (needs Rust 1.88+ and a C compiler)
- a prebuilt binary from the GitHub releases page (see docs/INSTALL.md in the
  project)

Do not install anything without the user's agreement.

## 2. Scan

```sh
scoras-pqc scan --root <dir> --out <tmp-or-report-dir> --format json,md -q
```

- Prefer an output directory outside the repository (for example the system
  temp directory) unless the user wants the reports kept.
- Exit code 0 means the scan ran; 1 only appears with `--fail-on`; 2 is an
  execution failure such as an unreadable path or no reachable endpoint (read
  stderr); 3 means invalid arguments.
- `scan` never modifies files and never uses the network, so it is safe to run
  without asking.

For TLS endpoints and SSH servers, only when the user names hosts they own or
are authorized to test:

```sh
scoras-pqc tls <host[:port]>... --out <dir> --format json,md
scoras-pqc ssh <host[:port]>... --out <dir> --format json,md
```

## 3. Read the results

Read `findings.json` (or `tls.json`, `ssh.json`). Do not paste the whole file to the user.
Each finding has `rule`, `category`, `severity`, `file`, `line` (or `host`,
`port`), `evidence`, `title`, `remediation`, `cwe` and `references`.

Summarize like this:

1. Counts by severity (`summary.by_severity`).
2. The high findings, grouped by rule, with file:line. Key exchange first
   (`ecdh-dh`, `rsa`, `pqc-blocked-by-config`, `tls-no-hybrid-kex`,
   `ssh-no-hybrid-kex`): traffic recorded today can be decrypted later.
3. Secrets (`private-key-block`, `aws-access-key-id`, `secret-in-config`,
   `hardcoded-secret`): recommend rotation. Values are redacted as
   `[REDACTED]`; never open the file to read or repeat a secret value.
4. Medium findings in one short list; low and info only as counts unless asked.

Always state that detection is pattern-based, can include false positives, and
is not a certification or an audit.

## 4. Propose migrations (never write crypto)

- Never implement or modify a cryptographic primitive. Use audited libraries.
- Key exchange: TLS 1.3 with `X25519MLKEM768` (OpenSSL 3.5+, BoringSSL, rustls,
  Go 1.24+); SSH `mlkem768x25519-sha256` (OpenSSH 9.9+); application-level
  ML-KEM-768 (FIPS 203) from an audited library.
- Signatures: plan ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); hash-based LMS/XMSS
  (SP 800-208) for firmware signing.
- Weak algorithms: AES-GCM or ChaCha20-Poly1305 instead of DES/3DES/RC4/ECB;
  SHA-256 or better instead of MD5/SHA-1 in security uses; a CSPRNG instead of
  `random`/`Math.random` for tokens.
- Show each change as a diff and ask for review before applying it. Explain the
  compatibility impact (clients, peers, libraries) of every protocol change.
- Dates to cite: NIST IR 8547 deprecates quantum-vulnerable public-key
  algorithms after 2030 and disallows them after 2035.

## 5. False positives

If a finding does not apply, say why. To suppress it, propose a precise
`.pqcignore` entry at the scan root (`path/file.py:42`, or
`rule:<id> <glob>`), with a comment explaining the reason, for the user to
approve.
