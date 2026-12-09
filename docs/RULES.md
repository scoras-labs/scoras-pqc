# Detection rules

<!-- Generated from `src/catalog.rs` by `tests/docs_sync.rs`; do not edit by hand. After changing the catalog run `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

Scoras PQC ships **29 rules**: 22 for `scan` (static, offline), 4 for `tls` and 3 for `ssh` (live probes).

Severity is migration priority, not exploitability. Within each level, key establishment exposed to harvest-now-decrypt-later is listed first. Confidence reflects the detection method (high: measured handshake, call resolved from a syntax tree, or key or certificate parsed from its file; medium: specific pattern; low: heuristic) and never changes the severity that `--fail-on` uses. The family groups rules as `domain.topic`. Quantum and classical status are given when they hold for everything the rule matches; the deadline is the published transition date. A finding whose matched text names an algorithm in the [algorithm catalog](ALGORITHMS.md) carries that algorithm's classification instead. Detection is pattern-based and reports false positives; findings can be suppressed with a `.pqcignore` file (see [USAGE.md](USAGE.md#ignoring-findings-pqcignore)). Secrets and fixed keys found in test paths (`tests/`, `test_*`, `*.spec.*` and similar) keep their rule id but are reported in the category `secret-in-test` with low severity.

## Index

| Rule | Category | Severity | CWE | Command |
|---|---|---|---|---|
| [`rsa`](#rsa) | Quantum-vulnerable cryptography | High | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`ecdh-dh`](#ecdh-dh) | Quantum-vulnerable cryptography | High | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`ecdsa-eddsa-dsa`](#ecdsa-eddsa-dsa) | Quantum-vulnerable cryptography | Medium | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`classical-certificate`](#classical-certificate) | Quantum-vulnerable cryptography | Medium | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`classical-public-key`](#classical-public-key) | Quantum-vulnerable cryptography | Medium | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`tls-no-hybrid-kex`](#tls-no-hybrid-kex) | Quantum-vulnerable cryptography | High | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `tls` |
| [`ssh-no-hybrid-kex`](#ssh-no-hybrid-kex) | Quantum-vulnerable cryptography | High | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `ssh` |
| [`private-key-block`](#private-key-block) | Secrets | High | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | `scan` |
| [`aws-access-key-id`](#aws-access-key-id) | Secrets | High | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `scan` |
| [`secret-in-config`](#secret-in-config) | Secrets | High | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `scan` |
| [`hardcoded-secret`](#hardcoded-secret) | Secrets | High | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `scan` |
| [`hardcoded-key-or-nonce`](#hardcoded-key-or-nonce) | Hard-coded keys and nonces | High | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | `scan` |
| [`hardcoded-key-bytes`](#hardcoded-key-bytes) | Hard-coded keys and nonces | High | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | `scan` |
| [`weak-cipher`](#weak-cipher) | Weak or legacy algorithms | High | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`ecb-mode`](#ecb-mode) | Weak or legacy algorithms | High | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`weak-hash`](#weak-hash) | Weak or legacy algorithms | Medium | [CWE-328](https://cwe.mitre.org/data/definitions/328.html) | `scan` |
| [`cbc-ctr-without-mac`](#cbc-ctr-without-mac) | Unauthenticated encryption | Medium | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) | `scan` |
| [`fake-pqc`](#fake-pqc) | Unverified post-quantum claims | Medium | none | `scan` |
| [`tls-verification-disabled`](#tls-verification-disabled) | TLS and SSH configuration | High | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | `scan` |
| [`curl-insecure`](#curl-insecure) | TLS and SSH configuration | Medium | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | `scan` |
| [`tls-legacy-version`](#tls-legacy-version) | TLS and SSH configuration | Medium | [CWE-326](https://cwe.mitre.org/data/definitions/326.html) | `scan` |
| [`pqc-blocked-by-config`](#pqc-blocked-by-config) | TLS and SSH configuration | Medium | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`weak-randomness`](#weak-randomness) | Weak randomness | Medium | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) | `scan` |
| [`tls-certificate-expiring`](#tls-certificate-expiring) | TLS endpoint operations | Medium | none | `tls` |
| [`tls-unreachable`](#tls-unreachable) | TLS endpoint operations | Info | none | `tls` |
| [`ssh-unreachable`](#ssh-unreachable) | TLS endpoint operations | Info | none | `ssh` |
| [`pqc-adoption`](#pqc-adoption) | Post-quantum signals | Info | none | `scan` |
| [`tls-hybrid-kex`](#tls-hybrid-kex) | Post-quantum signals | Info | none | `tls` |
| [`ssh-hybrid-kex`](#ssh-hybrid-kex) | Post-quantum signals | Info | none | `ssh` |

## Rules by category

### Quantum-vulnerable cryptography

RSA, elliptic-curve and Diffie-Hellman cryptography that a cryptographically relevant quantum computer breaks. Key establishment comes first (harvest now, decrypt later); signatures follow.

#### `rsa`

**RSA key generation, encryption or key transport**

- Severity: High · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `pqc.key-establishment` · Confidence: Medium · Quantum status: vulnerable · Replace with: ML-KEM-768 (FIPS 203) for key establishment; ML-DSA-65 (FIPS 204) for signatures · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/rsa/`](../tests/fixtures/rules/rsa/)
- Remediation: RSA is broken by Shor's algorithm. NIST IR 8547 deprecates RSA after 2030 and disallows it after 2035. For key establishment, move to ML-KEM-768 (FIPS 203), first as a hybrid with X25519 where the protocol supports it; for signatures, plan ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Start with data that must stay confidential beyond 2030 (harvest now, decrypt later).
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final)

#### `ecdh-dh`

**Classic key agreement (ECDH, X25519, X448, DH)**

- Severity: High · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `pqc.key-establishment` · Confidence: Medium · Quantum status: vulnerable · Replace with: X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/ecdh-dh/`](../tests/fixtures/rules/ecdh-dh/)
- Remediation: Elliptic-curve and finite-field Diffie-Hellman are broken by Shor's algorithm, and traffic recorded today can be decrypted later. NIST IR 8547 deprecates them after 2030 and disallows them after 2035. Adopt the hybrid X25519MLKEM768 (ML-KEM-768 from FIPS 203 combined with X25519) in TLS 1.3, and mlkem768x25519-sha256 in SSH; move to pure ML-KEM where policy requires it. Hybrid combiners are covered by SP 800-227 and SP 800-56C.
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final) · [NIST SP 800-56C Rev. 2 (key derivation, hybrid combiners)](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final)

#### `ecdsa-eddsa-dsa`

**Classic digital signature (ECDSA, EdDSA, DSA, RSA signatures, ECC curves)**

- Severity: Medium · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `pqc.signature` · Confidence: Medium · Quantum status: vulnerable · Replace with: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/ecdsa-eddsa-dsa/`](../tests/fixtures/rules/ecdsa-eddsa-dsa/)
- Remediation: Quantum-vulnerable signatures can be forged once a cryptographically relevant quantum computer exists. Past signatures are not exposed retroactively, so this ranks below key establishment. NIST IR 8547 deprecates ECDSA, EdDSA and RSA signatures after 2030 and disallows them after 2035; DSA signature generation is already disallowed. Plan ML-DSA (FIPS 204) as the general-purpose replacement, SLH-DSA (FIPS 205) for conservative long-lived roots, and LMS/XMSS (SP 800-208) for firmware signing.
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) · [NIST SP 800-208 (LMS/XMSS)](https://csrc.nist.gov/pubs/sp/800/208/final)

#### `classical-certificate`

**Certificate or certificate request with a quantum-vulnerable key or signature**

- Severity: Medium · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `pqc.certificate` · Confidence: High · Quantum status: vulnerable · Replace with: ML-DSA-65 certificate (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/classical-certificate/`](../tests/fixtures/rules/classical-certificate/)
- Remediation: The certificate's key or the signature on it uses RSA, elliptic curves or DSA, which a cryptographically relevant quantum computer breaks: certificates could then be forged. NIST IR 8547 deprecates these algorithms after 2030 and disallows them after 2035, so a certificate valid beyond those dates has to be replaced before it expires; the finding gives its expiry date. Find where the certificate is used, keep validity periods short, and plan reissue with ML-DSA (FIPS 204) as the clients and the certificate authority add support.
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)

#### `classical-public-key`

**Quantum-vulnerable public key in a file**

- Severity: Medium · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `pqc.public-key` · Confidence: High · Quantum status: vulnerable · Replace with: ML-DSA-65 (FIPS 204) for signatures; ML-KEM-768 (FIPS 203) for key establishment · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/classical-public-key/`](../tests/fixtures/rules/classical-public-key/)
- Remediation: The file holds an RSA, elliptic-curve, DSA or Diffie-Hellman public key (PEM, DER, JSON Web Key or OpenSSH). A cryptographically relevant quantum computer could derive the private key from it, then forge signatures or, for a key used in key establishment, decrypt recorded traffic. NIST IR 8547 deprecates these algorithms after 2030 and disallows them after 2035. Find what the key protects and plan its replacement: ML-DSA (FIPS 204) for signatures, ML-KEM (FIPS 203) for key establishment.
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)

#### `tls-no-hybrid-kex`

**Endpoint negotiated a classic key exchange**

- Severity: High · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `tls`
- Family: `pqc.key-establishment` · Confidence: High · Quantum status: vulnerable · Replace with: X25519MLKEM768 in TLS 1.3 (mlkem768x25519-sha256 in SSH) · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Remediation: The client offered X25519MLKEM768 first and the server chose a classic group, so recorded traffic is exposed to harvest-now-decrypt-later. Enable X25519MLKEM768 on the server or on its TLS terminator (CDN, load balancer, reverse proxy) and keep a classic group as fallback for older clients. This is a readiness gap, not an exploitable vulnerability today.
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `ssh-no-hybrid-kex`

**SSH server offers no hybrid post-quantum key exchange**

- Severity: High · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `ssh`
- Family: `pqc.key-establishment` · Confidence: High · Quantum status: vulnerable · Replace with: mlkem768x25519-sha256 (RFC 10042) or sntrup761x25519-sha512 (RFC 9941) in SSH · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Remediation: The server's key exchange list holds only classic methods (curve25519-sha256, ecdh-sha2-*, diffie-hellman-*), so SSH sessions recorded today are exposed to harvest-now-decrypt-later. Enable a hybrid method and list it first: mlkem768x25519-sha256 (RFC 10042; ML-KEM-768 from FIPS 203 with X25519) or sntrup761x25519-sha512 (RFC 9941; also announced as sntrup761x25519-sha512@openssh.com by earlier implementations). In OpenSSH, upgrade to a release that offers one and keep a classic method after it as fallback for older clients. The probe reads what the server offers, not what a given client negotiates. This is a readiness gap, not an exploitable vulnerability today.
- References: [RFC 10042 (SSH hybrid key exchange with ML-KEM)](https://www.rfc-editor.org/rfc/rfc10042.html) · [RFC 9941 (SSH key exchange sntrup761x25519-sha512)](https://www.rfc-editor.org/rfc/rfc9941.html) · [RFC 4253 (SSH transport layer protocol)](https://www.rfc-editor.org/rfc/rfc4253.html) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)


### Secrets

Passwords, tokens, API keys and private keys written in code or configuration. Values are always redacted in reports.

#### `private-key-block`

**Private key in source, configuration or a key file**

- Severity: High · CWE: [CWE-321](https://cwe.mitre.org/data/definitions/321.html) · Command: `scan`
- Family: `secret.private-key` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/private-key-block/`](../tests/fixtures/rules/private-key-block/)
- Remediation: Remove the key from the repository and rotate it: it remains in the version history and must be treated as compromised. Load keys at runtime from a secrets manager, KMS or HSM (NIST SP 800-57 Part 1).
- References: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

#### `aws-access-key-id`

**AWS access key ID**

- Severity: High · CWE: [CWE-798](https://cwe.mitre.org/data/definitions/798.html) · Command: `scan`
- Family: `secret.credential` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/aws-access-key-id/`](../tests/fixtures/rules/aws-access-key-id/)
- Remediation: Deactivate and rotate the key in IAM, then remove it from the code and its history. Prefer short-lived credentials (IAM roles, OIDC federation) over static keys.
- References: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

#### `secret-in-config`

**Credential in a configuration file (including MCP server configs)**

- Severity: High · CWE: [CWE-798](https://cwe.mitre.org/data/definitions/798.html) · Command: `scan`
- Family: `secret.credential` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/secret-in-config/`](../tests/fixtures/rules/secret-in-config/)
- Remediation: Reference the value from an environment variable or a secrets manager instead of writing it in the file, and rotate the exposed credential.
- References: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

#### `hardcoded-secret`

**Hard-coded password, token or API key**

- Severity: High · CWE: [CWE-798](https://cwe.mitre.org/data/definitions/798.html) · Command: `scan`
- Family: `secret.credential` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/hardcoded-secret/`](../tests/fixtures/rules/hardcoded-secret/)
- Remediation: Move the value out of the source (environment variable, secrets manager), rotate it, and purge it from the history if the repository was ever shared.
- References: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)


### Hard-coded keys and nonces

Fixed keys, IVs, nonces, salts or seeds embedded in code.

#### `hardcoded-key-or-nonce`

**Hard-coded key, IV, nonce, salt or seed (hex string)**

- Severity: High · CWE: [CWE-321](https://cwe.mitre.org/data/definitions/321.html) · Command: `scan`
- Family: `secret.key-material` · Confidence: Low
- Fixtures: [`tests/fixtures/rules/hardcoded-key-or-nonce/`](../tests/fixtures/rules/hardcoded-key-or-nonce/)
- Remediation: Generate keys with an approved random bit generator (SP 800-90A) and keep them in a KMS or HSM. Never reuse a fixed nonce or IV: with AES-GCM or ChaCha20-Poly1305 a repeated nonce breaks both confidentiality and integrity.
- References: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)

#### `hardcoded-key-bytes`

**Hard-coded key material (byte array)**

- Severity: High · CWE: [CWE-321](https://cwe.mitre.org/data/definitions/321.html) · Command: `scan`
- Family: `secret.key-material` · Confidence: Low
- Fixtures: [`tests/fixtures/rules/hardcoded-key-bytes/`](../tests/fixtures/rules/hardcoded-key-bytes/)
- Remediation: Generate keys with an approved random bit generator (SP 800-90A) and keep them in a KMS or HSM. A constant byte array (for example 0xAA repeated) used as a key or nonce gives no security at all.
- References: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)


### Weak or legacy algorithms

RC4, DES, 3DES, Blowfish, ECB mode, MD5 and SHA-1 in security contexts.

#### `weak-cipher`

**Broken or legacy cipher (RC4, DES, 3DES, Blowfish, RC2)**

- Severity: High · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `hygiene.cipher` · Confidence: Medium · Quantum status: weakened · Classical status: broken · Replace with: AES-256-GCM or ChaCha20-Poly1305
- Fixtures: [`tests/fixtures/rules/weak-cipher/`](../tests/fixtures/rules/weak-cipher/)
- Remediation: Replace with AES-256-GCM or ChaCha20-Poly1305 (Ascon-AEAD128 from SP 800-232 on constrained devices). TDEA (3DES) encryption has been disallowed by NIST since 2024; DES, RC4, RC2 and Blowfish are not approved. AES-256 also keeps a comfortable margin against Grover's algorithm.
- References: [NIST SP 800-131A Rev. 2 (algorithm transitions)](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-232 (Ascon)](https://csrc.nist.gov/pubs/sp/800/232/final)

#### `ecb-mode`

**ECB mode of operation**

- Severity: High · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `hygiene.mode` · Confidence: Medium · Classical status: broken · Replace with: An AEAD: AES-256-GCM or ChaCha20-Poly1305
- Fixtures: [`tests/fixtures/rules/ecb-mode/`](../tests/fixtures/rules/ecb-mode/)
- Remediation: ECB leaks plaintext patterns. Use an AEAD mode such as AES-GCM (SP 800-38D) or ChaCha20-Poly1305. SP 800-131A Rev. 3 (draft) proposes disallowing ECB for data encryption.
- References: [NIST SP 800-38A (block cipher modes)](https://csrc.nist.gov/pubs/sp/800/38/a/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-131A Rev. 3, initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)

#### `weak-hash`

**Weak hash function (MD5, MD4, SHA-1)**

- Severity: Medium · CWE: [CWE-328](https://cwe.mitre.org/data/definitions/328.html) · Command: `scan`
- Family: `hygiene.hash` · Confidence: Medium · Quantum status: weakened · Classical status: broken · Replace with: SHA-256 or stronger (SHA-2, SHA-3); a password KDF for passwords
- Fixtures: [`tests/fixtures/rules/weak-hash/`](../tests/fixtures/rules/weak-hash/)
- Remediation: Use SHA-256/384/512 or SHA-3 for security purposes, and a password KDF (PBKDF2, scrypt, Argon2) for passwords. SHA-1 is already disallowed for digital signature generation; SP 800-131A Rev. 3 (draft) proposes ending every SHA-1 use after 2030. A line that shows a non-security use (checksum, ETag, cache key, usedforsecurity=False) is reported at info severity with usage non-security; HMAC, Git object ids and digest values written down are not reported.
- References: [NIST SP 800-131A Rev. 2 (algorithm transitions)](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST SP 800-131A Rev. 3, initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)


### Unauthenticated encryption

CBC or CTR with no MAC or AEAD visible in the same file.

#### `cbc-ctr-without-mac`

**CBC/CTR encryption with no visible authentication**

- Severity: Medium · CWE: [CWE-353](https://cwe.mitre.org/data/definitions/353.html) · Command: `scan`
- Family: `hygiene.mode` · Confidence: Low · Replace with: An AEAD: AES-256-GCM or ChaCha20-Poly1305
- Fixtures: [`tests/fixtures/rules/cbc-ctr-without-mac/`](../tests/fixtures/rules/cbc-ctr-without-mac/)
- Remediation: Unauthenticated encryption allows tampering and, with CBC, padding-oracle attacks. Prefer an AEAD (AES-GCM, ChaCha20-Poly1305). If CBC or CTR must stay, apply encrypt-then-MAC with HMAC-SHA-256 and verify before decrypting. The MAC may live in another file, so confirm before acting.
- References: [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-38A (block cipher modes)](https://csrc.nist.gov/pubs/sp/800/38/a/final)


### Unverified post-quantum claims

A file names a post-quantum algorithm but never calls one.

#### `fake-pqc`

**Post-quantum algorithm named but never used**

- Severity: Medium · CWE: none · Command: `scan`
- Family: `pqc.claim` · Confidence: Low
- Fixtures: [`tests/fixtures/rules/fake-pqc/`](../tests/fixtures/rules/fake-pqc/)
- Remediation: The file names ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC or their predecessors but contains no encapsulation, key generation, signing or hybrid-group call. Confirm that the post-quantum path actually runs (official test vectors, interop with an independent implementation) or correct the claim.
- References: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)


### TLS and SSH configuration

Disabled certificate verification, legacy protocol versions and group lists that block a post-quantum handshake.

#### `tls-verification-disabled`

**TLS certificate verification disabled**

- Severity: High · CWE: [CWE-295](https://cwe.mitre.org/data/definitions/295.html) · Command: `scan`
- Family: `transport.verification` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/tls-verification-disabled/`](../tests/fixtures/rules/tls-verification-disabled/)
- Remediation: Re-enable certificate and hostname verification. For internal endpoints, trust a private CA explicitly instead of turning checks off. Without verification a man-in-the-middle is trivial, and any key exchange, classic or post-quantum, becomes meaningless.
- References: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `curl-insecure`

**curl without certificate verification (-k / --insecure)**

- Severity: Medium · CWE: [CWE-295](https://cwe.mitre.org/data/definitions/295.html) · Command: `scan`
- Family: `transport.verification` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/curl-insecure/`](../tests/fixtures/rules/curl-insecure/)
- Remediation: Remove -k/--insecure and pass --cacert with the right CA bundle for internal hosts.
- References: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `tls-legacy-version`

**Legacy protocol version (SSL 2/3, TLS 1.0/1.1)**

- Severity: Medium · CWE: [CWE-326](https://cwe.mitre.org/data/definitions/326.html) · Command: `scan`
- Family: `transport.version` · Confidence: Medium · Classical status: deprecated · Replace with: TLS 1.3 (TLS 1.2 at minimum)
- Fixtures: [`tests/fixtures/rules/tls-legacy-version/`](../tests/fixtures/rules/tls-legacy-version/)
- Remediation: Disable SSL 3.0, TLS 1.0 and TLS 1.1. Require TLS 1.2 at minimum and prefer TLS 1.3: the hybrid post-quantum key exchange X25519MLKEM768 exists only in TLS 1.3. US federal agencies must support TLS 1.3 by January 2, 2030 (OMB M-26-15, cited in NIST IR 8547).
- References: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

#### `pqc-blocked-by-config`

**Key-exchange list pinned to classic groups only**

- Severity: Medium · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Command: `scan`
- Family: `pqc.key-establishment` · Confidence: Medium · Quantum status: vulnerable · Replace with: X25519MLKEM768 in TLS 1.3 (mlkem768x25519-sha256 in SSH) · Deadline: deprecated after 2030, disallowed after 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/pqc-blocked-by-config/`](../tests/fixtures/rules/pqc-blocked-by-config/)
- Remediation: This setting pins TLS groups or SSH key-exchange algorithms to classic ones, which prevents a hybrid post-quantum handshake even when both sides support it. Put X25519MLKEM768 first for TLS (supported by OpenSSL 3.5+, BoringSSL, rustls and Go 1.24+) or mlkem768x25519-sha256 for SSH (OpenSSH 9.9+), and keep classic groups only as a fallback.
- References: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final)


### Weak randomness

Non-cryptographic random generators near keys, tokens or passwords.

#### `weak-randomness`

**Non-cryptographic random generator near key material**

- Severity: Medium · CWE: [CWE-338](https://cwe.mitre.org/data/definitions/338.html) · Command: `scan`
- Family: `hygiene.random` · Confidence: Low · Classical status: broken · Replace with: The operating system CSPRNG (SP 800-90A DRBG)
- Fixtures: [`tests/fixtures/rules/weak-randomness/`](../tests/fixtures/rules/weak-randomness/)
- Remediation: Use a cryptographically secure generator: secrets or os.urandom (Python), crypto.getRandomValues or crypto.randomBytes (JavaScript), crypto/rand (Go), SecureRandom (Java), OsRng or getrandom (Rust). NIST SP 800-90A specifies approved DRBGs.
- References: [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)


### TLS endpoint operations

Certificate expiry and reachability of probed endpoints.

#### `tls-certificate-expiring`

**Certificate expires within 30 days**

- Severity: Medium · CWE: none · Command: `tls`
- Family: `transport.certificate` · Confidence: High
- Remediation: Renew the certificate and automate renewal (for example with ACME) to avoid an outage.
- References: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `tls-unreachable`

**Endpoint unreachable or handshake failed**

- Severity: Info · CWE: none · Command: `tls`
- Family: `transport.reachability` · Confidence: High
- Remediation: Check the host name, port, firewall and certificate chain. The recorded error has the detail; a browser would fail the same way. For endpoints signed by an internal CA, pass its certificate with --ca.

#### `ssh-unreachable`

**SSH endpoint unreachable or no key exchange list received**

- Severity: Info · CWE: none · Command: `ssh`
- Family: `transport.reachability` · Confidence: High
- Remediation: Check the host name, port and firewall, and that the port speaks SSH. The recorded error has the detail: no identification string, an unsupported protocol version, a timeout or a malformed first packet.
- References: [RFC 4253 (SSH transport layer protocol)](https://www.rfc-editor.org/rfc/rfc4253.html)


### Post-quantum signals

Evidence that standardized post-quantum or hybrid cryptography is already in use.

#### `pqc-adoption`

**Post-quantum or hybrid algorithm in use**

- Severity: Info · CWE: none · Command: `scan`
- Family: `pqc.adoption` · Confidence: Medium
- Fixtures: [`tests/fixtures/rules/pqc-adoption/`](../tests/fixtures/rules/pqc-adoption/)
- Remediation: Informational. Check the parameter choice: NIST recommends ML-KEM-768 as the default ML-KEM parameter set (NIST IR 8547).
- References: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

#### `tls-hybrid-kex`

**Endpoint negotiated the hybrid post-quantum key exchange**

- Severity: Info · CWE: none · Command: `tls`
- Family: `pqc.adoption` · Confidence: High · Quantum status: hybrid · Classical status: acceptable
- Remediation: Informational: every successful round negotiated X25519MLKEM768. The certificate signature is still classic; post-quantum certificates (ML-DSA) are not yet deployed in the public Web PKI.
- References: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

#### `ssh-hybrid-kex`

**SSH server offers a hybrid post-quantum key exchange**

- Severity: Info · CWE: none · Command: `ssh`
- Family: `pqc.adoption` · Confidence: High · Quantum status: hybrid · Classical status: acceptable
- Remediation: Informational: the server's key exchange list holds a hybrid method (mlkem768x25519-sha256 or sntrup761x25519-sha512). Whether a session uses it depends on the client, which must offer the same method; check that the hybrid method is listed before the classic ones. Host keys are still classic signatures; there is no standard post-quantum SSH host key algorithm yet.
- References: [RFC 10042 (SSH hybrid key exchange with ML-KEM)](https://www.rfc-editor.org/rfc/rfc10042.html) · [RFC 9941 (SSH key exchange sntrup761x25519-sha512)](https://www.rfc-editor.org/rfc/rfc9941.html) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)
