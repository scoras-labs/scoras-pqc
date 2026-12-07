# NIST alignment

How Scoras PQC maps to the NIST post-quantum standards and transition guidance.
Status reviewed in **December 2026** against the primary sources on
[csrc.nist.gov](https://csrc.nist.gov/projects/post-quantum-cryptography). This
page is guidance for prioritizing work; it is not legal or compliance advice.

- [The standards](#the-standards)
- [The transition timeline](#the-transition-timeline)
- [Classical algorithms and their status](#classical-algorithms-and-their-status)
- [Hybrid key establishment](#hybrid-key-establishment)
- [How each rule maps to NIST](#how-each-rule-maps-to-nist)
- [What Scoras PQC does not claim](#what-scoras-pqc-does-not-claim)
- [Sources](#sources)

## The standards

| Document | Algorithm | Purpose | Status |
|---|---|---|---|
| [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM (from CRYSTALS-Kyber) | Key encapsulation (key establishment) | Final, August 2024 |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA (from CRYSTALS-Dilithium) | Digital signatures | Final, August 2024 |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA (from SPHINCS+) | Stateless hash-based signatures | Final, August 2024 |
| [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) | LMS, XMSS | Stateful hash-based signatures (firmware, code signing) | Final, 2020 |
| FIPS 206 | FN-DSA (from Falcon) | Compact lattice signatures | In development; not final |
| HQC | HQC | Backup KEM based on different mathematics (codes) | Selected March 2025; draft standard in development |
| [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) | KEMs in general | How to use KEMs, including hybrid combinations | Final, September 2025 |
| [SP 800-56C Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final) | Key derivation | Combining shared secrets (hybrid key establishment) | Final |
| [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) | Transition | Deprecation and disallowance dates for quantum-vulnerable algorithms | Final, October 2026 |
| [SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) / [Rev. 3 draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) | Transition | Status of classical algorithms and key sizes | Rev. 2 final; Rev. 3 initial public draft (October 2024) |
| [SP 800-52 Rev. 2](https://csrc.nist.gov/pubs/sp/800/52/r2/final) | TLS | TLS configuration for federal systems | Final; next revision to address hybrid TLS |
| [SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final) | Ascon | Lightweight authenticated encryption and hashing | Final, August 2025 |
| [IR 7966](https://csrc.nist.gov/pubs/ir/7966/final) | SSH | Managing SSH access, including the verification of host keys | Final, October 2015 |

NIST also runs an additional digital signature process to diversify signature
schemes; it reached its third round in May 2026. None of those candidates is a
standard yet, and Scoras PQC does not recommend them.

**Parameter sets.** FIPS 203 defines ML-KEM-512, ML-KEM-768 and ML-KEM-1024;
ML-KEM-768 is the general-purpose default, and it is what the hybrid TLS group
`X25519MLKEM768` uses. FIPS 204 defines ML-DSA-44, ML-DSA-65 and ML-DSA-87. The
TLS probe recognizes ML-DSA and all twelve pure SLH-DSA parameter sets in server
certificates by their NIST object identifiers.

## The transition timeline

```mermaid
timeline
    title Post-quantum transition (NIST and U.S. federal policy)
    2024 : FIPS 203, 204, 205 published (August)
    2025 : HQC selected as backup KEM (March)
         : SP 800-227 final (September)
    2026 : IR 8547 final (October), supporting EO 14412 and OMB M-26-15
    2030 : TLS 1.3 required in federal systems (by January 2)
         : Quantum-vulnerable public-key algorithms deprecated after 2030
         : PQC key establishment in the most sensitive federal systems (by December 31)
    2031 : PQC signatures in the most sensitive federal systems (by December 31)
    2035 : Quantum-vulnerable public-key algorithms disallowed under NIST standards
         : NSM-10 target for completing the migration
```

From NIST IR 8547 (final, October 2026):

- Quantum-vulnerable public-key cryptography (RSA, ECDSA, EdDSA, finite-field
  and elliptic-curve Diffie-Hellman and MQV, RSA key transport) at 112-bit
  security or more is **deprecated after 2030** and **disallowed after 2035**
  under NIST standards and guidelines.
- *Deprecated* means it may still be used, but the user accepts the risk;
  *disallowed* means it may no longer be used for applying cryptographic
  protection.
- The report supports Executive Order 14412 and OMB Memorandum M-26-15, which
  require the U.S. Government's most sensitive systems to adopt post-quantum
  cryptography for key establishment by **December 31, 2030** and for digital
  signatures by **December 31, 2031**, prioritizing systems with data expected
  to remain sensitive in 2030. Executive Order 14306 and M-26-15 also require
  federal systems to support **TLS 1.3 no later than January 2, 2030**.
- National Security Memorandum 10 set 2035 as the target for completing the
  migration.

These dates bind U.S. federal systems, but they are the reference most
regulators, auditors and vendors worldwide are aligning to. Data that must stay
confidential beyond the arrival of a cryptographically relevant quantum computer
is already at risk today if its key exchange is classic: that is why Scoras PQC
ranks key establishment first.

## Classical algorithms and their status

| Algorithm family | Threat | NIST status | Scoras PQC rule | Severity |
|---|---|---|---|---|
| RSA (encryption, key transport) | Shor's algorithm | Deprecated after 2030, disallowed after 2035 (IR 8547) | `rsa` | High |
| ECDH, X25519, X448, finite-field DH | Shor's algorithm; harvest now, decrypt later | Deprecated after 2030, disallowed after 2035 | `ecdh-dh`, `tls-no-hybrid-kex` | High |
| ECDSA, EdDSA, DSA, RSA signatures | Shor's algorithm (forgery once a quantum computer exists) | Deprecated after 2030, disallowed after 2035; DSA signature generation is no longer approved (FIPS 186-5) | `ecdsa-eddsa-dsa` | Medium |
| DES, 3DES/TDEA, RC4, RC2, Blowfish | Classical attacks | DES withdrawn; TDEA encryption disallowed (SP 800-131A Rev. 2/Rev. 3 draft); RC4 not approved | `weak-cipher` | High |
| ECB mode | Leaks plaintext patterns | Rev. 3 draft proposes disallowing ECB for data encryption | `ecb-mode` | High |
| MD5, SHA-1 in security use | Collisions | SHA-1 deprecated, to be disallowed after 2030 (Rev. 3 draft); MD5 not approved | `weak-hash` | Medium |
| AES-128/192/256, SHA-256/384/512, SHA-3 | Grover's algorithm only halves effective strength | Remain approved; AES-256 and SHA-384+ give the widest margin | none | |

Symmetric cryptography and hashes are not broken by quantum computers; the
transition is about public-key algorithms.

## Hybrid key establishment

A hybrid scheme combines a classical algorithm with a post-quantum one, so the
result stays secure as long as either component holds. NIST permits hybrid key
establishment: SP 800-227 describes how to combine KEMs, and SP 800-56C Rev. 2
covers deriving a key from more than one shared secret. A hybrid scheme can be
used in a FIPS 140-validated module when at least one component is
NIST-approved.

In TLS 1.3 the deployed hybrid is **`X25519MLKEM768`** (IANA group `0x11EC`):
X25519 combined with ML-KEM-768. It is the default in current Chrome, Edge and
Firefox, is offered by major CDNs, and is supported by OpenSSL 3.5+, BoringSSL,
rustls and Go 1.24+. In SSH the equivalent is `mlkem768x25519-sha256`
(OpenSSH 9.9+). Scoras PQC:

- offers `X25519MLKEM768` first in its TLS probe, exactly like a browser, and
  reports `tls-hybrid-kex` (info) or `tls-no-hybrid-kex` (high) per endpoint;
- treats configuration lines that already include a hybrid group as a positive
  signal (`pqc-adoption`) rather than as a classic finding;
- flags configuration that pins TLS groups or SSH key exchange to classic
  algorithms only, or that leaves TLS 1.3 disabled (`pqc-blocked-by-config`),
  because it prevents a hybrid handshake even when both sides support one.

Post-quantum certificate signatures (ML-DSA, SLH-DSA) are not yet broadly
available in the public Web PKI. The probe reports the certificate's key and
signature so their migration can be planned after key exchange.

## How each rule maps to NIST

| Rule | Primary references |
|---|---|
| `rsa` | IR 8547; FIPS 203 (replacement for key establishment); FIPS 204 (replacement for signatures); SP 800-227 |
| `ecdh-dh` | IR 8547; FIPS 203; SP 800-227; SP 800-56C Rev. 2 |
| `ecdsa-eddsa-dsa` | IR 8547; FIPS 204; FIPS 205; SP 800-208 |
| `tls-no-hybrid-kex`, `tls-hybrid-kex` | IR 8547; FIPS 203; SP 800-227; SP 800-52 Rev. 2 |
| `pqc-blocked-by-config` | IR 8547; FIPS 203; SP 800-227 |
| `pqc-adoption` | FIPS 203; FIPS 204; FIPS 205 |
| `fake-pqc` | FIPS 203; FIPS 204 |
| `weak-cipher` | SP 800-131A Rev. 2 and Rev. 3 draft |
| `ecb-mode` | SP 800-38A; SP 800-38D; SP 800-131A Rev. 3 draft |
| `cbc-ctr-without-mac` | SP 800-38A; SP 800-38D |
| `weak-hash` | SP 800-131A Rev. 2 and Rev. 3 draft |
| `weak-randomness` | SP 800-90A Rev. 1 |
| `tls-verification-disabled`, `curl-insecure`, `tls-legacy-version` | SP 800-52 Rev. 2 |
| `ssh-host-key-verification-disabled` | IR 7966 |
| Secrets and fixed keys | SP 800-57 Part 1 Rev. 5 |

Each finding in `report.md` and `findings.json` links the exact documents. The
full list is generated from the rule catalog in [RULES.md](RULES.md).

## What Scoras PQC does not claim

- It does not certify NIST, FIPS 140 or CNSA compliance. Validation of a
  cryptographic module is done by accredited laboratories under the CMVP.
- A clean report does not prove the absence of quantum-vulnerable cryptography:
  detection is pattern-based, and cryptography inside compiled dependencies,
  hardware or third-party services is out of view.
- It does not choose parameters for you beyond the general NIST defaults. For
  high-value systems, have a cryptographer review the migration plan.

## Sources

- NIST Post-Quantum Cryptography project: <https://csrc.nist.gov/projects/post-quantum-cryptography>
- FIPS 203, 204, 205: <https://csrc.nist.gov/pubs/fips/203/final>, <https://csrc.nist.gov/pubs/fips/204/final>, <https://csrc.nist.gov/pubs/fips/205/final>
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*: <https://csrc.nist.gov/pubs/ir/8547/final>
- SP 800-227, *Recommendations for Key-Encapsulation Mechanisms*: <https://csrc.nist.gov/pubs/sp/800/227/final>
- SP 800-56C Rev. 2: <https://csrc.nist.gov/pubs/sp/800/56/c/r2/final>
- SP 800-131A Rev. 2: <https://csrc.nist.gov/pubs/sp/800/131/a/r2/final>; Rev. 3 initial public draft: <https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd>
- SP 800-52 Rev. 2: <https://csrc.nist.gov/pubs/sp/800/52/r2/final>
- SP 800-208: <https://csrc.nist.gov/pubs/sp/800/208/final>
- SP 800-232: <https://csrc.nist.gov/pubs/sp/800/232/final>
- NIST IR 7966, *Security of Interactive and Automated Access Management Using Secure Shell (SSH)*: <https://csrc.nist.gov/pubs/ir/7966/final>
