# Scoras PQC scan report

> Detection is pattern-based and reports false positives: confirm every item before acting on it. This report is not a certification or an audit.

| | |
|---|---|
| Target | `examples/demo-app` |
| Generated | 2026-12-07T22:58:40Z |
| Version | Scoras PQC 0.2.0 |
| Files scanned | 5 |
| Files skipped (binary, too large or unreadable) | 0 |
| Files excluded by the ignore file | 0 |
| Findings suppressed by the ignore file | 0 |
| Findings suppressed in code | 0 |
| Baseline | none |
| .gitignore | applied (Git repository) |
| Configuration file | none |
| Duration | 0.23 s |

## Summary

| Severity | Findings |
|---|---:|
| High | 8 |
| Medium | 6 |
| Low | 1 |
| Info | 1 |

| Category | Findings |
|---|---:|
| Quantum-vulnerable cryptography | 5 |
| Secrets | 1 |
| Weak or legacy algorithms | 2 |
| Unverified post-quantum claims | 1 |
| TLS and SSH configuration | 4 |
| Weak randomness | 1 |
| Secrets in test files | 1 |
| Post-quantum signals | 1 |

| Context | Findings |
|---|---:|
| production | 15 |
| test | 1 |

1 finding(s) sit in test, vendored, generated, documentation or example code. They are listed in their own section and do not count for --fail-on unless --fail-on-all-contexts is given.

Severity is migration priority, not exploitability. Within each level, key establishment exposed to harvest-now-decrypt-later is listed first. Confidence reflects how a finding was detected (high: measured handshake; medium: specific pattern; low: heuristic) and never changes the severity that --fail-on uses.

## Cryptographic inventory

Every algorithm the findings name, in all contexts, post-quantum and hybrid first. Post-quantum (safe) and hybrid algorithms are assets, reported at info severity, not problems. A hybrid is listed under its own name, never as its classical component.

| Algorithm | Primitive | Quantum status | Parameters | Findings | Files |
|---|---|---|---|---:|---:|
| X25519MLKEM768 | `key-establishment` | hybrid | – | 1 | 1 |
| ECDH | `key-establishment` | vulnerable | – | 1 | 1 |
| RSA | `key-establishment` | vulnerable | RSA-2048 | 1 | 1 |
| X25519 | `key-establishment` | vulnerable | – | 3 | 2 |
| MD5 | `hash` | weakened | – | 1 | 1 |
| ECB | `cipher-mode` | – | – | 1 | 1 |
| TLS 1.0 | `protocol` | – | – | 1 | 1 |

## Findings, highest priority first

| Severity | Confidence | Category | Rule | Location | Evidence |
|---|---|---|---|---|---|
| High | High | Quantum-vulnerable cryptography | `ecdh-dh` | `config/nginx.conf:5` | `ssl_ecdh_curve X25519:prime256v1;` |
| High | Medium | Quantum-vulnerable cryptography | `ecdh-dh` | `src/pqc_ready.py:2` | `from cryptography.hazmat.primitives.asymmetric import x25519` |
| High | High | Quantum-vulnerable cryptography | `ecdh-dh` | `src/pqc_ready.py:5` | `return x25519.X25519PrivateKey.generate()` |
| High | High | Quantum-vulnerable cryptography | `rsa` | `src/session.py:9` | `server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)` |
| High | High | Quantum-vulnerable cryptography | `ecdh-dh` | `src/session.py:13` | `return private_key.exchange(ec.ECDH(), peer_public_key)` |
| High | Medium | Secrets | `hardcoded-secret` | `src/session.py:30` | `PAYMENTS_API_KEY = [REDACTED]` |
| High | High | Weak or legacy algorithms | `ecb-mode` | `src/session.py:20` | `return AES.new(key, AES.MODE_ECB).encrypt(data)` |
| High | Medium | TLS and SSH configuration | `tls-verification-disabled` | `src/session.py:27` | `return requests.get(url, verify=False, timeout=10)` |
| Medium | High | TLS and SSH configuration | `pqc-blocked-by-config` | `config/nginx.conf:3` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` |
| Medium | High | TLS and SSH configuration | `pqc-blocked-by-config` | `config/nginx.conf:5` | `ssl_ecdh_curve X25519:prime256v1;` |
| Medium | High | Weak or legacy algorithms | `weak-hash` | `src/session.py:17` | `return hashlib.md5(password.encode()).hexdigest()` |
| Medium | Low | Unverified post-quantum claims | `fake-pqc` | `src/pqc_ready.py` | `names a post-quantum algorithm but has no encapsulation, key generation, signing or hybrid-group call` |
| Medium | High | TLS and SSH configuration | `tls-legacy-version` | `config/nginx.conf:3` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` |
| Medium | Low | Weak randomness | `weak-randomness` | `src/session.py:23` | `session_token = "".join(random.choice("abcdef0123456789") for _ in range(32))` |
| Info | High | Post-quantum signals | `pqc-adoption` | `config/nginx-pq.conf:5` | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |

## Findings outside production code

| Severity | Confidence | Category | Rule | Location | Evidence | Context |
|---|---|---|---|---|---|---|
| Low | Medium | Secrets in test files | `hardcoded-secret` | `tests/test_session.py:2` | `TEST_TOKEN = [REDACTED]` | test |

## What to do, per rule

### `rsa`: RSA key generation, encryption or key transport

**Severity:** High · [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

**Family:** `pqc.key-establishment` · **Confidence:** Medium · **Quantum status:** vulnerable · **Replace with:** ML-KEM-768 (FIPS 203) for key establishment; ML-DSA-65 (FIPS 204) for signatures · **Deadline:** deprecated after 2030, disallowed after 2035 (NIST IR 8547)

**Remediation:** RSA is broken by Shor's algorithm. NIST IR 8547 deprecates RSA after 2030 and disallows it after 2035. For key establishment, move to ML-KEM-768 (FIPS 203), first as a hybrid with X25519 where the protocol supports it; for signatures, plan ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Start with data that must stay confidential beyond 2030 (harvest now, decrypt later).

**References:** [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final)

### `ecdh-dh`: Classic key agreement (ECDH, X25519, X448, DH)

**Severity:** High · [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

**Family:** `pqc.key-establishment` · **Confidence:** Medium · **Quantum status:** vulnerable · **Replace with:** X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum · **Deadline:** deprecated after 2030, disallowed after 2035 (NIST IR 8547)

**Remediation:** Elliptic-curve and finite-field Diffie-Hellman are broken by Shor's algorithm, and traffic recorded today can be decrypted later. NIST IR 8547 deprecates them after 2030 and disallows them after 2035. Adopt the hybrid X25519MLKEM768 (ML-KEM-768 from FIPS 203 combined with X25519) in TLS 1.3, and mlkem768x25519-sha256 in SSH; move to pure ML-KEM where policy requires it. Hybrid combiners are covered by SP 800-227 and SP 800-56C.

**References:** [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final) · [NIST SP 800-56C Rev. 2 (key derivation, hybrid combiners)](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final)

### `hardcoded-secret`: Hard-coded password, token or API key

**Severity:** High · [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

**Family:** `secret.credential` · **Confidence:** Medium

**Remediation:** Move the value out of the source (environment variable, secrets manager), rotate it, and purge it from the history if the repository was ever shared.

**References:** [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

### `ecb-mode`: ECB mode of operation

**Severity:** High · [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

**Family:** `hygiene.mode` · **Confidence:** Medium · **Classical status:** broken · **Replace with:** An AEAD: AES-256-GCM or ChaCha20-Poly1305

**Remediation:** ECB leaks plaintext patterns. Use an AEAD mode such as AES-GCM (SP 800-38D) or ChaCha20-Poly1305. SP 800-131A Rev. 3 (draft) proposes disallowing ECB for data encryption.

**References:** [NIST SP 800-38A (block cipher modes)](https://csrc.nist.gov/pubs/sp/800/38/a/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-131A Rev. 3, initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)

### `weak-hash`: Weak hash function (MD5, MD4, SHA-1)

**Severity:** Medium · [CWE-328](https://cwe.mitre.org/data/definitions/328.html)

**Family:** `hygiene.hash` · **Confidence:** Medium · **Quantum status:** weakened · **Classical status:** broken · **Replace with:** SHA-256 or stronger (SHA-2, SHA-3); a password KDF for passwords

**Remediation:** Use SHA-256/384/512 or SHA-3 for security purposes, and a password KDF (PBKDF2, scrypt, Argon2) for passwords. SHA-1 is already disallowed for digital signature generation; SP 800-131A Rev. 3 (draft) proposes ending every SHA-1 use after 2030. A line that shows a non-security use (checksum, ETag, cache key, usedforsecurity=False) is reported at info severity with usage non-security; HMAC, Git object ids and digest values written down are not reported.

**References:** [NIST SP 800-131A Rev. 2 (algorithm transitions)](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST SP 800-131A Rev. 3, initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)

### `tls-verification-disabled`: TLS certificate verification disabled

**Severity:** High · [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

**Family:** `transport.verification` · **Confidence:** Medium

**Remediation:** Re-enable certificate and hostname verification. For internal endpoints, trust a private CA explicitly instead of turning checks off. Without verification a man-in-the-middle is trivial, and any key exchange, classic or post-quantum, becomes meaningless.

**References:** [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

### `tls-legacy-version`: Legacy protocol version (SSL 2/3, TLS 1.0/1.1)

**Severity:** Medium · [CWE-326](https://cwe.mitre.org/data/definitions/326.html)

**Family:** `transport.version` · **Confidence:** Medium · **Classical status:** deprecated · **Replace with:** TLS 1.3 (TLS 1.2 at minimum)

**Remediation:** Disable SSL 3.0, TLS 1.0 and TLS 1.1. Require TLS 1.2 at minimum and prefer TLS 1.3: the hybrid post-quantum key exchange X25519MLKEM768 exists only in TLS 1.3. US federal agencies must support TLS 1.3 by January 2, 2030 (OMB M-26-15, cited in NIST IR 8547).

**References:** [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

### `pqc-blocked-by-config`: Configuration rules out the hybrid post-quantum key exchange

**Severity:** Medium · [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

**Family:** `pqc.key-establishment` · **Confidence:** Medium · **Quantum status:** vulnerable · **Replace with:** X25519MLKEM768 in TLS 1.3 (mlkem768x25519-sha256 in SSH) · **Deadline:** deprecated after 2030, disallowed after 2035 (NIST IR 8547)

**Remediation:** This setting pins TLS groups or SSH key-exchange algorithms to classic ones, or leaves TLS 1.3 disabled, which prevents a hybrid post-quantum handshake even when both sides support it. Put X25519MLKEM768 first for TLS (supported by OpenSSL 3.5+, BoringSSL, rustls and Go 1.24+) or mlkem768x25519-sha256 for SSH (OpenSSH 9.9+), and keep classic groups only as a fallback. The hybrid groups exist only in TLS 1.3: where a protocol list or a maximum version leaves it out, enable it.

**References:** [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final)

### `weak-randomness`: Non-cryptographic random generator near key material

**Severity:** Medium · [CWE-338](https://cwe.mitre.org/data/definitions/338.html)

**Family:** `hygiene.random` · **Confidence:** Low · **Classical status:** broken · **Replace with:** The operating system CSPRNG (SP 800-90A DRBG)

**Remediation:** Use a cryptographically secure generator: secrets or os.urandom (Python), crypto.getRandomValues or crypto.randomBytes (JavaScript), crypto/rand (Go), SecureRandom (Java), OsRng or getrandom (Rust). NIST SP 800-90A specifies approved DRBGs.

**References:** [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)

### `fake-pqc`: Post-quantum algorithm named but never used

**Severity:** Medium

**Family:** `pqc.claim` · **Confidence:** Low

**Remediation:** The file names ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC or their predecessors and does cryptography (encryption, key agreement, signatures or key generation), but contains no post-quantum encapsulation, key generation, signing or hybrid-group call. Confirm that the post-quantum path actually runs (official test vectors, interop with an independent implementation) or correct the claim. A file that only writes about these algorithms and protects nothing is not reported.

**References:** [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)

### `pqc-adoption`: Post-quantum or hybrid algorithm in use

**Severity:** Info

**Family:** `pqc.adoption` · **Confidence:** Medium

**Remediation:** Informational. Check the parameter choice: NIST recommends ML-KEM-768 as the default ML-KEM parameter set (NIST IR 8547).

**References:** [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

## What each category means

- **Quantum-vulnerable cryptography:** RSA, elliptic-curve and Diffie-Hellman cryptography that a cryptographically relevant quantum computer breaks. Key establishment comes first (harvest now, decrypt later); signatures follow.
- **Secrets:** Passwords, tokens, API keys and private keys written in code or configuration. Values are always redacted in reports.
- **Weak or legacy algorithms:** RC4, DES, 3DES, Blowfish, ECB mode, MD5 and SHA-1 in security contexts.
- **Unverified post-quantum claims:** A file names a post-quantum algorithm but never calls one.
- **TLS and SSH configuration:** Disabled certificate verification, legacy protocol versions and group lists that block a post-quantum handshake.
- **Weak randomness:** Non-cryptographic random generators near keys, tokens or passwords.
- **Secrets in test files:** Secrets or fixed keys in test paths. Usually fixtures, still worth confirming.
- **Post-quantum signals:** Evidence that standardized post-quantum or hybrid cryptography is already in use.

## NIST timeline at a glance

- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) are final standards since August 2024. ML-KEM-768 is the recommended default for key establishment.
- NIST IR 8547 (final): RSA, ECDSA, EdDSA, finite-field and elliptic-curve Diffie-Hellman at 112-bit security or more are deprecated after 2030 and disallowed after 2035.
- Hybrid key exchange (for example X25519MLKEM768 in TLS 1.3) is the transition path: it stays secure if either component holds (SP 800-227, SP 800-56C).
- Key establishment comes first, because traffic recorded today can be decrypted once a quantum computer exists. Signatures follow.

---

<sub>Generated by Scoras PQC 0.2.0, an open-source tool by Scoras Digital. https://github.com/scoras-labs/scoras-pqc</sub>
