# CBOM: how scan findings map to CycloneDX

`scoras-pqc scan --format cbom` writes `cbom.cdx.json`, a CycloneDX
cryptography bill of materials (CBOM): every cryptographic asset the scan
found, with where it was found. The default is CycloneDX 1.6;
`--cbom-spec 1.7` (or `cbom_spec = "1.7"` in `.scoras-pqc.toml`) writes 1.7.
Both validate against the official schemas in CI.

The CBOM is an inventory, not a list of problems. Post-quantum assets
(ML-KEM, ML-DSA, SLH-DSA, hybrid groups) are components like any other, and
the file has no `vulnerabilities` section. The priorities, remediation and
gating stay in `findings.json`, `report.md` and SARIF.

Detection is pattern-based, with false positives, and the CBOM is not a
certification or audit. `metadata.properties` carries that disclaimer.

## Document

| CycloneDX field | Value |
|---|---|
| `bomFormat`, `specVersion` | `CycloneDX`, `1.6` (or `1.7`) |
| `serialNumber` | `urn:uuid:` derived from the time, the root and the findings, so one run has one serial number |
| `version` | `1` |
| `metadata.timestamp` | Time of the scan (UTC) |
| `metadata.tools.components[0]` | `Scoras PQC`, its version, publisher `Scoras Digital`, repository link |
| `metadata.properties` | `scoras-pqc:disclaimer` |
| `components` | One `cryptographic-asset` per asset below |

## Which findings become components

| Findings | Asset type | One component per |
|---|---|---|
| A known algorithm: the catalog name (`asset.algorithm`) is set (rules `rsa`, `ecdh-dh`, `ecdsa-eddsa-dsa`, `classical-certificate`, `classical-public-key`, `weak-cipher`, `weak-hash`, `ecb-mode`, `pqc-adoption`, `pqc-blocked-by-config`). A parsed certificate or public key counts as the algorithm of its key, with its size or curve | `algorithm` | Algorithm, primitive and parameter |
| A protocol version from the catalog (`tls-legacy-version`) | `protocol` | Version |
| An X.509 certificate parsed from a file (`classical-certificate`, and `pqc-adoption` for a post-quantum certificate), in addition to its key's algorithm | `certificate` | Finding |
| A private key (`private-key-block`), in a key file or written into code or configuration | `related-crypto-material` | Finding |
| A fixed key, IV, nonce, salt or seed (`hardcoded-key-or-nonce`, `hardcoded-key-bytes`) | `related-crypto-material` | Finding |

The CBOM leaves out the following findings, because they are not
cryptographic assets. They stay in the other reports.

- Passwords, tokens and API keys (`hardcoded-secret`, `secret-in-config`, `aws-access-key-id`).
- Non-cryptographic randomness (`weak-randomness`).
- Configuration problems: disabled certificate verification (`tls-verification-disabled`, `curl-insecure`), disabled SSH host key verification (`ssh-host-key-verification-disabled`) and CBC or CTR without a MAC (`cbc-ctr-without-mac`).
- `fake-pqc`, which says that a file does not use what it names.

The CBOM also leaves out every finding that the ignore file, an inline suppression or a baseline left out.

Each component has one `evidence.occurrences` entry per finding:

- `location` is the file, relative to the scan root;
- `line` is the line;
- `additionalContext` is the redacted evidence.

No secret value is written.

## Evidence and confidence

Every component also says how its findings were found, with the same labels as
the Markdown, JSON and CSV reports (see [USAGE.md](USAGE.md#confidence)):

| Property | Values |
|---|---|
| `scoras-pqc:confidence` | `high`, `medium` or `low` |
| `scoras-pqc:detection` | `pattern`, `ast`, `parsed`, `network` |
| `scoras-pqc:context` | `production`, `test`, `vendor`, `generated`, `docs`, `example` |

`evidence.identity` carries the same information in CycloneDX terms, with
`field` set to `name`:

| Detection | `methods[].technique` | `methods[].value` |
|---|---|---|
| `pattern` | `source-code-analysis` | text pattern in source or configuration |
| `ast` | `source-code-analysis` | call to a known cryptographic API resolved from the syntax tree |
| `parsed` | `other` | key, certificate or server configuration read by a parser for its format |
| `network` | `other` | live TLS handshake |

CycloneDX asks for a confidence between 0 and 1. Scoras PQC fills it with a
**fixed ordinal mapping** of its three levels:

| Confidence | `confidence` |
|---|---|
| `high` | 0.9 |
| `medium` | 0.6 |
| `low` | 0.3 |

These numbers only keep the order of the levels. They are **not calibrated
probabilities**: 0.9 does not mean that nine findings in ten are correct.
Compare them with each other, not with confidences from other tools.

### Several findings for one component

An algorithm or protocol component groups every finding of that asset, which
may have been found in different ways and in different places (production
code and tests, for example). The labels are then aggregated with a fixed
rule, independent of the order of the findings:

- `scoras-pqc:confidence` and `identity[].confidence` are the **highest**
  confidence of the findings;
- `scoras-pqc:detection` lists each detection once, comma-separated, in the
  order `pattern`, `ast`, `parsed`, `network`;
- `scoras-pqc:context` lists each context once, comma-separated, in the order
  `production`, `test`, `vendor`, `generated`, `docs`, `example`, so a
  component used in production code always starts with `production`;
- `identity[].methods` has one entry per detection, in the same order, whose
  `confidence` is the highest confidence of the findings with that detection.

`evidence.occurrences` keeps one entry per finding, so nothing is lost by the
aggregation. `scoras-pqc:contexts` (alphabetical) is kept unchanged for
existing consumers.

## Algorithms

| CycloneDX field | Value |
|---|---|
| `bom-ref` | `crypto/algorithm/<name>[-<parameter>]`, lowercase |
| `name` | The catalog name, followed by the parameter when there is one (`RSA OAEP with SHA-256`, `ECDH P-256`). When the parameter already contains the name, it is used alone (`ML-KEM-768`). |
| `algorithmProperties.primitive` | From the table below |
| `algorithmProperties.parameterSetIdentifier` | The parameter set: `768` for ML-KEM-768, `SHA2-128s` for SLH-DSA-SHA2-128s, `128` for AES-128, `256` for SHA-256 |
| `algorithmProperties.mode` | `gcm`, `cbc` or `ctr` from an AES parameter; `ecb` for `ecb-mode` |
| `algorithmProperties.padding` | `oaep` or `pkcs1v15` from an RSA parameter |
| `algorithmProperties.curve` (1.6), `ellipticCurve` (1.7) | Curve names as CycloneDX recommends: `nist/P-256`, `nist/P-384`, `nist/P-521`, `secg/secp256k1`, `other/Curve25519`, `other/Curve448`, `other/Ed25519`, `other/Ed448` |
| `algorithmProperties.algorithmFamily` (1.7 only) | From the table below, when the family is in the CycloneDX list |
| `algorithmProperties.nistQuantumSecurityLevel` | See [NIST security category](#nist-security-category) |
| `properties` | `scoras-pqc:quantum-status`, `scoras-pqc:classical-status`, `scoras-pqc:replacement`, `scoras-pqc:parameter`, `scoras-pqc:rules`, `scoras-pqc:contexts`, `scoras-pqc:findings`, `scoras-pqc:confidence`, `scoras-pqc:detection`, `scoras-pqc:context` |

The parameter is always kept in the name and in `scoras-pqc:parameter`. It
goes into a structured field only when the mapping is exact. For example,
the hash in `PSS with SHA-256` is not written as the padding.

| Catalog algorithm | `primitive` | `algorithmFamily` (1.7) |
|---|---|---|
| RSA (key establishment) | `pke` | none (the CycloneDX family names a padding) |
| RSA (signature) | `signature` | none (as above) |
| ECDH | `key-agree` | `ECDH` |
| X25519, X448 | `key-agree` | `ECDH` |
| DH | `key-agree` | `FFDH` |
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512 | `kem` | none |
| ML-KEM | `kem` | `ML-KEM` |
| HQC | `kem` | none |
| ECDSA | `signature` | `ECDSA` |
| EdDSA | `signature` | `EdDSA` |
| DSA | `signature` | `DSA` |
| ML-DSA | `signature` | `ML-DSA` |
| SLH-DSA | `signature` | `SLH-DSA` |
| FN-DSA | `signature` | none |
| AES-128, AES-192, AES-256 | `block-cipher`; `ae` with GCM; `key-wrap` (1.7) or `other` (1.6) for key wrap | `AES` |
| ChaCha20-Poly1305 | `ae` | `ChaCha20` |
| 3DES, DES, RC2, Blowfish | `block-cipher` | `3DES`, `DES`, `RC2`, `Blowfish` |
| RC4 | `stream-cipher` | `RC4` |
| ECB (`ecb-mode`) | `block-cipher`, mode `ecb` (the cipher is not identified) | none |
| MD4, MD5, SHA-1 | `hash` | `MD4`, `MD5`, `SHA-1` |
| SHA-256, SHA-384, SHA-512 | `hash` | `SHA-2` |
| SHA3-256, SHA3-384, SHA3-512 | `hash` | `SHA-3` |

A test checks that every algorithm in `catalog/algorithms.toml` has a
primitive here, so a new algorithm cannot be added without one.

### NIST security category

`nistQuantumSecurityLevel` is written only where an official document sets
it. Otherwise it is left out.

| Algorithm | Level | Source |
|---|---|---|
| ML-KEM-512, ML-KEM-768, ML-KEM-1024 | 1, 3, 5 | FIPS 203 |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | 2, 3, 5 | FIPS 204 |
| SLH-DSA, 128, 192 and 256 parameter sets | 1, 3, 5 | FIPS 205 |
| AES-128, AES-192, AES-256 | 1, 3, 5 | The categories are defined by these key searches |
| SHA-256 and SHA3-256, SHA-384 and SHA3-384 | 2, 4 | The categories are defined by these collision searches |
| Hybrid groups with ML-KEM-768 or ML-KEM-1024 | 3, 5 | The category of their ML-KEM component |
| Quantum-vulnerable algorithms (RSA, ECC, finite-field DH) | 0 | None of the categories is met |
| Classically broken algorithms (MD4, MD5, SHA-1, DES, 3DES, RC4) | 0 | None of the categories is met |

FN-DSA and HQC have no level until their standards are final. SHA-512,
SHA3-512, ChaCha20-Poly1305, RC2, Blowfish and sntrup761 have no level
either.

## Protocols

| CycloneDX field | Value |
|---|---|
| `bom-ref` | `crypto/protocol/<name>` |
| `name` | `TLS 1.0`, `TLS 1.1`, `SSL 2.0`, `SSL 3.0` |
| `protocolProperties.type` | `tls` for TLS, `other` for SSL |
| `protocolProperties.version` | `1.0`, `1.1`, `2.0`, `3.0` |
| `properties` | As for algorithms |

## Certificates

| CycloneDX field | Value |
|---|---|
| `bom-ref` | `crypto/certificate/<fingerprint>` |
| `name` | The subject name, else `X.509 certificate` |
| `certificateProperties` | `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter` (when the certificate has them), `certificateFormat` `X.509`, and `certificateExtension` when the file is a `.pem`, `.crt`, `.cer` or `.der` file. With 1.7: `certificateFileExtension` in place of `certificateExtension`, `serialNumber`, and `relatedCryptographicAssets` with the bom-ref of the key's `algorithm` component |
| `properties` | `scoras-pqc:quantum-status`, `scoras-pqc:classical-status` and `scoras-pqc:replacement` of the key, `scoras-pqc:rules`, `scoras-pqc:contexts`, `scoras-pqc:fingerprint`, `scoras-pqc:confidence`, `scoras-pqc:detection`, `scoras-pqc:context` |

A certificate request (CSR) is not a certificate: only its key's algorithm is
listed.

## Related cryptographic material

| CycloneDX field | Value |
|---|---|
| `bom-ref` | `crypto/related-crypto-material/<type>-<fingerprint>` |
| `name` | `private key`, `key`, `initialization vector`, `nonce`, `salt` or `seed` |
| `relatedCryptoMaterialProperties.type` | `private-key` for `private-key-block`, with `format` `PEM`, or `DER`, `JWK` or `OpenSSH` for a parsed key file. For fixed material, the type comes from the words of the flagged identifier: `initialization-vector` (iv), `nonce`, `salt`, `seed`, otherwise `key`. |
| `properties` | `scoras-pqc:rules`, `scoras-pqc:contexts`, `scoras-pqc:fingerprint`, `scoras-pqc:confidence`, `scoras-pqc:detection`, `scoras-pqc:context` |

## 1.6 and 1.7

The two versions carry the same assets. Version 1.7 adds `algorithmFamily`
and writes the curve as `ellipticCurve`, because `curve` is deprecated in
1.7. For certificates, 1.7 adds the serial number and the link to the key's
algorithm, and writes the file extension as `certificateFileExtension`,
because `certificateExtension` is deprecated in 1.7. 1.6 is the default because more tools read it.
