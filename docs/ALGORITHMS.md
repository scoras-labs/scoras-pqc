# Algorithm catalog

<!-- Generated from `catalog/algorithms.toml` by `tests/docs_sync.rs`; do not edit by hand. After changing the catalog run `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

The algorithms Scoras PQC recognizes and how it classifies them. When the text a rule matched names one of them (by name, alias or variant; case, spaces, `-` and `_` are ignored), the finding carries this classification instead of the rule's generic one; a variant also fills `asset.parameter`. **Quantum status:** vulnerable (broken by Shor's algorithm on a cryptographically relevant quantum computer), weakened (quantum search lowers the security margin in theory, but NIST still approves it), safe, or hybrid (a classical and a post-quantum algorithm combined). **Classical status:** acceptable (approved for new use), deprecated (being retired: limited, legacy-only or not approved), or broken (practical attacks, or disallowed for this use); a dash means it depends on parameters a pattern cannot see, such as key size. Every entry cites official documents, consulted on the date shown. This is a reference for prioritizing migration work, not a certification.

## Key establishment

| Algorithm | Quantum status | Classical status | Replace with | Deadline |
|---|---|---|---|---|
| RSA | vulnerable | – | ML-KEM-768 (FIPS 203) for key establishment; ML-DSA-65 (FIPS 204) for signatures | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| ECDH | vulnerable | – | X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| X25519 | vulnerable | acceptable | X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| X448 | vulnerable | acceptable | X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| DH | vulnerable | – | X25519MLKEM768 (hybrid) now; ML-KEM-768 (FIPS 203) where policy requires pure post-quantum | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| X25519MLKEM768 | hybrid | acceptable | – | – |
| SecP256r1MLKEM768 | hybrid | acceptable | – | – |
| SecP384r1MLKEM1024 | hybrid | acceptable | – | – |
| mlkem768x25519-sha256 | hybrid | acceptable | – | – |
| sntrup761x25519-sha512 | hybrid | acceptable | – | – |
| ML-KEM | safe | acceptable | – | – |
| HQC | safe | – | – | – |

- **RSA**. Also matches: `rsaEncryption`, `RSAES-OAEP`, `RSAES-PKCS1-v1_5`, `PKCS1_OAEP`, `PKCS1_v1_5`, `RSACryptoServiceProvider`, `RsaPrivateKey`, `RsaPublicKey`, `genrsa`. Variants: `RSA-OAEP` (OAEP with SHA-1), `RSA-OAEP-256` (OAEP with SHA-256), `RSA1_5` (PKCS #1 v1.5). CycloneDX registry family: `RSAES-PKCS1`, `RSAES-OAEP`. OID: `1.2.840.113549.1.1.1`. Classical strength depends on the key size; NIST requires at least 2048 bits (SP 800-131A Rev. 2). Sources: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **ECDH**. Also matches: `ECDHE`, `ECDiffieHellman`, `ECDiffieHellmanCng`, `createECDH`, `ECDH_compute_key`. Variants: `ECDH-ES` (ephemeral-static), `secp256r1` (P-256), `prime256v1` (P-256), `P-256`, `secp384r1` (P-384), `P-384`, `secp521r1` (P-521), `P-521`, `ecdh-sha2-nistp256` (P-256), `ecdh-sha2-nistp384` (P-384), `ecdh-sha2-nistp521` (P-521). CycloneDX registry family: `ECDH`. OID: `1.3.132.1.12`. Sources: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/).
- **X25519**. Also matches: `Curve25519`, `x25519_dalek`, `X25519PrivateKey`, `X25519PublicKey`, `EVP_PKEY_X25519`. CycloneDX registry family: `ECDH`. OID: `1.3.101.110`. Sources: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748), [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024).
- **X448**. Also matches: `Curve448`, `EVP_PKEY_X448`. CycloneDX registry family: `ECDH`. OID: `1.3.101.111`. Sources: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748), [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **DH**. Also matches: `DHE`, `FFDH`, `DiffieHellman`, `createDiffieHellman`, `createDiffieHellmanGroup`, `EVP_PKEY_DH`, `DH_generate_key`, `DH_generate_parameters`, `DH_generate_parameters_ex`, `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group-exchange-sha256`. Variants: `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192`. CycloneDX registry family: `FFDH`. OID: `1.2.840.10046.2.1`. Classical strength depends on the group size; NIST requires at least 2048 bits (SP 800-131A Rev. 2). Sources: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **X25519MLKEM768**. Not in the CycloneDX registry: Combination of two algorithms; the registry lists the components, not the combination. Sources: [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748).
- **SecP256r1MLKEM768**. Not in the CycloneDX registry: Combination of two algorithms; the registry lists the components, not the combination. Sources: [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- **SecP384r1MLKEM1024**. Not in the CycloneDX registry: Combination of two algorithms; the registry lists the components, not the combination. Sources: [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- **mlkem768x25519-sha256**. Not in the CycloneDX registry: Combination of two algorithms; the registry lists the components, not the combination. SSH key exchange that combines ML-KEM-768 with X25519. Sources: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748).
- **sntrup761x25519-sha512**. Also matches: `sntrup761x25519-sha512@openssh.com`. Not in the CycloneDX registry: Combination of two algorithms; the registry lists the components, not the combination. SSH key exchange that combines Streamlined NTRU Prime with X25519. Its post-quantum part is not a NIST standard; mlkem768x25519-sha256 uses ML-KEM (FIPS 203). Sources: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748).
- **ML-KEM**. Variants: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`. CycloneDX registry family: `ML-KEM`. OID: `2.16.840.1.101.3.4.4.3` (ML-KEM-1024), `2.16.840.1.101.3.4.4.1` (ML-KEM-512), `2.16.840.1.101.3.4.4.2` (ML-KEM-768). Sources: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- **HQC**. Variants: `HQC-128`, `HQC-192`, `HQC-256`. Not in the CycloneDX registry: Not listed in cryptography-defs.json (CycloneDX 1.7.2); NIST selected it in 2025 and the standard is in development. Selected by NIST in 2025 as a second post-quantum KEM, as a backup to ML-KEM; its standard (FIPS 207) was not final when consulted, so it is not yet approved. Sources: [NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption (2025-03-11)](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).

## Signatures

| Algorithm | Quantum status | Classical status | Replace with | Deadline |
|---|---|---|---|---|
| RSA | vulnerable | – | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| ECDSA | vulnerable | – | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| EdDSA | vulnerable | acceptable | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots | deprecated after 2030, disallowed after 2035 (NIST IR 8547) |
| DSA | vulnerable | deprecated | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots | – |
| ML-DSA | safe | acceptable | – | – |
| SLH-DSA | safe | acceptable | – | – |
| FN-DSA | safe | – | – | – |

- **RSA**. Also matches: `ssh-rsa`, `RSASSA-PKCS1-v1_5`, `RSASSA-PSS`. Variants: `RS256` (PKCS #1 v1.5 with SHA-256), `RS384` (PKCS #1 v1.5 with SHA-384), `RS512` (PKCS #1 v1.5 with SHA-512), `PS256` (PSS with SHA-256), `PS384` (PSS with SHA-384), `PS512` (PSS with SHA-512), `RSA-PSS` (PSS), `SHA1withRSA` (PKCS #1 v1.5 with SHA-1), `SHA224withRSA` (PKCS #1 v1.5 with SHA-224), `SHA256withRSA` (PKCS #1 v1.5 with SHA-256), `SHA384withRSA` (PKCS #1 v1.5 with SHA-384), `SHA512withRSA` (PKCS #1 v1.5 with SHA-512), `RSA-SHA1` (PKCS #1 v1.5 with SHA-1), `RSA-SHA256` (PKCS #1 v1.5 with SHA-256), `RSA-SHA384` (PKCS #1 v1.5 with SHA-384), `RSA-SHA512` (PKCS #1 v1.5 with SHA-512). CycloneDX registry family: `RSASSA-PKCS1`, `RSASSA-PSS`. OID: `1.2.840.113549.1.1.1`. Classical strength depends on the key size; NIST requires at least 2048 bits (SP 800-131A Rev. 2). Sources: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **ECDSA**. Also matches: `EC`. Variants: `ES256` (P-256 with SHA-256), `ES384` (P-384 with SHA-384), `ES512` (P-521 with SHA-512), `secp256r1` (P-256), `prime256v1` (P-256), `P-256`, `ECDSA P-256` (P-256), `ecdsa-sha2-nistp256` (P-256), `secp384r1` (P-384), `P-384`, `ECDSA P-384` (P-384), `ecdsa-sha2-nistp384` (P-384), `secp521r1` (P-521), `P-521`, `ECDSA P-521` (P-521), `ecdsa-sha2-nistp521` (P-521), `secp256k1`, `SHA1withECDSA` (SHA-1), `SHA224withECDSA` (SHA-224), `SHA256withECDSA` (SHA-256), `SHA384withECDSA` (SHA-384), `SHA512withECDSA` (SHA-512), `ECDSA-SHA256` (SHA-256), `ECDSA-SHA384` (SHA-384), `ECDSA-SHA512` (SHA-512). CycloneDX registry family: `ECDSA`. OID: `1.2.840.10045.2.1`. Sources: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/).
- **EdDSA**. Variants: `Ed25519`, `ssh-ed25519` (Ed25519), `Ed448`. CycloneDX registry family: `EdDSA`. OID: `1.3.101.112` (Ed25519), `1.3.101.113` (Ed448). Sources: [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032), [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037), [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **DSA**. Also matches: `ssh-dss`. Variants: `SHA1withDSA` (SHA-1), `SHA224withDSA` (SHA-224), `SHA256withDSA` (SHA-256). CycloneDX registry family: `DSA`. OID: `1.2.840.10040.4.1`. FIPS 186-5 no longer approves DSA for signature generation; it remains only to verify existing signatures. Sources: [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf).
- **ML-DSA**. Variants: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. CycloneDX registry family: `ML-DSA`. OID: `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `2.16.840.1.101.3.4.3.18` (ML-DSA-65), `2.16.840.1.101.3.4.3.19` (ML-DSA-87). Sources: [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
- **SLH-DSA**. Variants: `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`, `SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f`, `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`. CycloneDX registry family: `SLH-DSA`. OID: `2.16.840.1.101.3.4.3.21` (SLH-DSA-SHA2-128f), `2.16.840.1.101.3.4.3.20` (SLH-DSA-SHA2-128s), `2.16.840.1.101.3.4.3.23` (SLH-DSA-SHA2-192f), `2.16.840.1.101.3.4.3.22` (SLH-DSA-SHA2-192s), `2.16.840.1.101.3.4.3.25` (SLH-DSA-SHA2-256f), `2.16.840.1.101.3.4.3.24` (SLH-DSA-SHA2-256s), `2.16.840.1.101.3.4.3.27` (SLH-DSA-SHAKE-128f), `2.16.840.1.101.3.4.3.26` (SLH-DSA-SHAKE-128s), `2.16.840.1.101.3.4.3.29` (SLH-DSA-SHAKE-192f), `2.16.840.1.101.3.4.3.28` (SLH-DSA-SHAKE-192s), `2.16.840.1.101.3.4.3.31` (SLH-DSA-SHAKE-256f), `2.16.840.1.101.3.4.3.30` (SLH-DSA-SHAKE-256s). Sources: [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
- **FN-DSA**. Also matches: `Falcon`. Variants: `FN-DSA-512`, `FN-DSA-1024`, `Falcon-512` (FN-DSA-512), `Falcon-1024` (FN-DSA-1024). Not in the CycloneDX registry: Not listed in cryptography-defs.json (CycloneDX 1.7.2); the standard (FIPS 206) is in development. Falcon, to be published by NIST as FN-DSA in FIPS 206; the standard was in development when consulted, so it is not yet approved. Sources: [NIST Post-Quantum Cryptography Standardization (project page; FIPS 206 for FN-DSA in development)](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization).

## Ciphers

| Algorithm | Quantum status | Classical status | Replace with | Deadline |
|---|---|---|---|---|
| AES-128 | weakened | acceptable | AES-256 for data that must stay confidential for decades | – |
| AES-192 | safe | acceptable | – | – |
| AES-256 | safe | acceptable | – | – |
| ChaCha20-Poly1305 | safe | acceptable | – | – |
| 3DES | weakened | broken | AES-256-GCM or ChaCha20-Poly1305 | – |
| DES | weakened | broken | AES-256-GCM or ChaCha20-Poly1305 | – |
| RC4 | weakened | broken | AES-256-GCM or ChaCha20-Poly1305 | – |
| RC2 | weakened | deprecated | AES-256-GCM or ChaCha20-Poly1305 | – |
| Blowfish | weakened | deprecated | AES-256-GCM or ChaCha20-Poly1305 | – |

- **AES-128**. Variants: `AES-128-GCM` (GCM), `A128GCM` (GCM), `AES-128-CBC` (CBC), `AES-128-CTR` (CTR), `A128KW` (key wrap), `A128CBC-HS256` (CBC with HMAC-SHA-256). CycloneDX registry family: `AES`. Grover's algorithm lowers the cost of key search in theory, so the status is weakened, not vulnerable. NIST still approves AES-128 and uses key search on it to define post-quantum security category 1 (NIST IR 8547). Sources: [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **AES-192**. Variants: `AES-192-GCM` (GCM), `A192GCM` (GCM), `AES-192-CBC` (CBC), `A192KW` (key wrap), `A192CBC-HS384` (CBC with HMAC-SHA-384). CycloneDX registry family: `AES`. Sources: [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final).
- **AES-256**. Variants: `AES-256-GCM` (GCM), `A256GCM` (GCM), `AES-256-CBC` (CBC), `AES-256-CTR` (CTR), `A256KW` (key wrap), `A256CBC-HS512` (CBC with HMAC-SHA-512). CycloneDX registry family: `AES`. Sources: [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final).
- **ChaCha20-Poly1305**. CycloneDX registry family: `ChaCha20`. OID: `1.2.840.113549.1.9.16.3.18`. Sources: [RFC 8439](https://www.rfc-editor.org/info/rfc8439/).
- **3DES**. Also matches: `TDEA`, `TripleDES`, `DESede`, `DES-EDE3`, `DES-EDE-CBC`, `DES-EDE3-CBC`. CycloneDX registry family: `3DES`. Disallowed for encryption after 2023 (SP 800-131A Rev. 2); the 64-bit block limits how much data one key can protect. Sources: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **DES**. Also matches: `DES-CBC`, `DES-ECB`, `DES-CFB`, `DES-OFB`. CycloneDX registry family: `DES`. FIPS 46-3 was withdrawn in 2005; a 56-bit key falls to exhaustive search. Sources: [FIPS 46-3](https://csrc.nist.gov/pubs/fips/46-3/final).
- **RC4**. Also matches: `ARC4`, `ARCFOUR`. CycloneDX registry family: `RC4`. OID: `1.2.840.113549.3.4`. Prohibited in every version of TLS (RFC 7465). Sources: [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465.html).
- **RC2**. Also matches: `RC2-CBC`. CycloneDX registry family: `RC2`. Not among the block ciphers NIST approves (SP 800-131A Rev. 2); its 64-bit block limits how much data one key can protect. Sources: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **Blowfish**. Also matches: `BF-CBC`. CycloneDX registry family: `Blowfish`. Not among the block ciphers NIST approves (SP 800-131A Rev. 2); its 64-bit block limits how much data one key can protect. Sources: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).

## Cipher modes

| Algorithm | Quantum status | Classical status | Replace with | Deadline |
|---|---|---|---|---|
| ECB | – | broken | An AEAD: AES-256-GCM or ChaCha20-Poly1305 | – |

- **ECB**. Also matches: `EcbMode`. Not in the CycloneDX registry: A mode of operation, not an algorithm; the registry names modes inside the patterns of block ciphers. Identical plaintext blocks give identical ciphertext blocks, so patterns in the data stay visible. Sources: [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final).

## Hash functions

| Algorithm | Quantum status | Classical status | Replace with | Deadline |
|---|---|---|---|---|
| MD4 | weakened | broken | SHA-256 or stronger (SHA-2, SHA-3); a password KDF for passwords | – |
| MD5 | weakened | broken | SHA-256 or stronger (SHA-2, SHA-3); a password KDF for passwords | – |
| SHA-1 | weakened | broken | SHA-256 or stronger (SHA-2, SHA-3); a password KDF for passwords | – |
| SHA-256 | weakened | acceptable | – | – |
| SHA-384 | safe | acceptable | – | – |
| SHA-512 | safe | acceptable | – | – |
| SHA3-256 | weakened | acceptable | – | – |
| SHA3-384 | safe | acceptable | – | – |
| SHA3-512 | safe | acceptable | – | – |

- **MD4**. CycloneDX registry family: `MD4`. OID: `1.2.840.113549.2.4`. Sources: [RFC 6150](https://www.rfc-editor.org/rfc/rfc6150.html).
- **MD5**. CycloneDX registry family: `MD5`. OID: `1.2.840.113549.2.5`. Not acceptable where collision resistance is required, such as digital signatures (RFC 6151). Sources: [RFC 6151](https://datatracker.ietf.org/doc/html/rfc6151).
- **SHA-1**. CycloneDX registry family: `SHA-1`. OID: `1.3.14.3.2.26`. Disallowed for digital signature generation; allowed only to verify existing signatures (SP 800-131A Rev. 2). Sources: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **SHA-256**. Also matches: `SHA2-256`. CycloneDX registry family: `SHA-2`. OID: `2.16.840.1.101.3.4.2.1`. Quantum search lowers the cost of finding collisions in theory, so the status is weakened, not vulnerable. NIST still approves SHA-256 and uses collision search on it to define post-quantum security category 2 (NIST IR 8547). Sources: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **SHA-384**. Also matches: `SHA2-384`. CycloneDX registry family: `SHA-2`. OID: `2.16.840.1.101.3.4.2.2`. Sources: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).
- **SHA-512**. Also matches: `SHA2-512`. CycloneDX registry family: `SHA-2`. OID: `2.16.840.1.101.3.4.2.3`. Sources: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).
- **SHA3-256**. CycloneDX registry family: `SHA-3`. OID: `2.16.840.1.101.3.4.2.8`. Same output length as SHA-256, so the same status: weakened in theory, still approved. Sources: [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).
- **SHA3-384**. CycloneDX registry family: `SHA-3`. OID: `2.16.840.1.101.3.4.2.9`. Sources: [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).
- **SHA3-512**. CycloneDX registry family: `SHA-3`. OID: `2.16.840.1.101.3.4.2.10`. Sources: [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).

## Protocols

| Algorithm | Quantum status | Classical status | Replace with | Deadline |
|---|---|---|---|---|
| SSL 2.0 | – | broken | TLS 1.3 (TLS 1.2 at minimum) | – |
| SSL 3.0 | – | broken | TLS 1.3 (TLS 1.2 at minimum) | – |
| TLS 1.0 | – | deprecated | TLS 1.3 (TLS 1.2 at minimum) | – |
| TLS 1.1 | – | deprecated | TLS 1.3 (TLS 1.2 at minimum) | – |

- **SSL 2.0**. Also matches: `SSLv2`, `SSL2`, `SSL2_VERSION`. Not in the CycloneDX registry: A protocol version, not an algorithm; the registry has no protocols (they are described by protocolProperties). Sources: [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html).
- **SSL 3.0**. Also matches: `SSLv3`, `SSL3`, `SSL3_VERSION`, `VersionSSL30`. Not in the CycloneDX registry: A protocol version, not an algorithm; the registry has no protocols (they are described by protocolProperties). Must not be used (RFC 7568). Sources: [RFC 7568](https://datatracker.ietf.org/doc/html/rfc7568).
- **TLS 1.0**. Also matches: `TLSv1`, `TLSv1.0`, `TLS1`, `TLS1_VERSION`, `VersionTLS10`. Not in the CycloneDX registry: A protocol version, not an algorithm; the registry has no protocols (they are described by protocolProperties). Must not be used (RFC 8996). Sources: [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html).
- **TLS 1.1**. Also matches: `TLSv1.1`, `TLS1_1_VERSION`, `VersionTLS11`. Not in the CycloneDX registry: A protocol version, not an algorithm; the registry has no protocols (they are described by protocolProperties). Must not be used (RFC 8996). Sources: [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html).

## Sources

| Document | Consulted |
|---|---|
| [FIPS 180-4, Secure Hash Standard (SHS)](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) | 2026-12-06 |
| [FIPS 186-5, Digital Signature Standard (DSS)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) | 2026-12-06 |
| [FIPS 197, Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final) | 2026-12-06 |
| [FIPS 202, SHA-3 Standard](https://csrc.nist.gov/pubs/fips/202/final) | 2026-12-06 |
| [FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final) | 2026-12-06 |
| [FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final) | 2026-12-06 |
| [FIPS 205, Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final) | 2026-12-06 |
| [FIPS 46-3, Data Encryption Standard (withdrawn on 2005-05-19)](https://csrc.nist.gov/pubs/fips/46-3/final) | 2026-12-06 |
| [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final) | 2026-12-06 |
| [NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption (2025-03-11)](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption) | 2026-12-07 |
| [NIST Post-Quantum Cryptography Standardization (project page; FIPS 206 for FN-DSA in development)](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) | 2026-12-07 |
| [RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://datatracker.ietf.org/doc/html/rfc10024) | 2026-12-06 |
| [RFC 6150, MD4 to Historic Status](https://www.rfc-editor.org/rfc/rfc6150.html) | 2026-12-06 |
| [RFC 6151, Updated Security Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms](https://datatracker.ietf.org/doc/html/rfc6151) | 2026-12-06 |
| [RFC 7465, Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465.html) | 2026-12-06 |
| [RFC 7518, JSON Web Algorithms (JWA)](https://www.rfc-editor.org/info/rfc7518/) | 2026-12-06 |
| [RFC 7568, Deprecating Secure Sockets Layer Version 3.0](https://datatracker.ietf.org/doc/html/rfc7568) | 2026-12-06 |
| [RFC 7748, Elliptic Curves for Security](https://datatracker.ietf.org/doc/html/rfc7748) | 2026-12-06 |
| [RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA)](https://datatracker.ietf.org/doc/html/rfc8032) | 2026-12-06 |
| [RFC 8037, CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JOSE](https://datatracker.ietf.org/doc/html/rfc8037) | 2026-12-06 |
| [RFC 8439, ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/info/rfc8439/) | 2026-12-06 |
| [RFC 8996, Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996.html) | 2026-12-06 |
| [NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) | 2026-12-06 |
| [NIST SP 800-38A, Recommendation for Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final) | 2026-12-06 |
