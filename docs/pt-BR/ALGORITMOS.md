# Catálogo de algoritmos

<!-- Gerado a partir de `catalog/algorithms.toml` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar o catálogo, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

Os algoritmos que o Scoras PQC reconhece e como os classifica. Quando o trecho encontrado por uma regra cita um deles (pelo nome, apelido ou variante; maiúsculas, espaços, `-` e `_` não importam), o achado recebe esta classificação no lugar da classificação genérica da regra; uma variante também preenche `asset.parameter`. **Situação quântica:** vulnerável (quebrado pelo algoritmo de Shor num computador quântico criptograficamente relevante), enfraquecido (a busca quântica reduz a margem de segurança em teoria, mas o NIST continua aprovando), seguro ou híbrido (um algoritmo clássico e um pós-quântico combinados). **Situação clássica:** aceitável (aprovado para uso novo), obsoleto (em retirada: limitado, só legado ou não aprovado) ou quebrado (ataques práticos, ou proibido para este uso); um traço indica que depende de parâmetros que um padrão de texto não vê, como o tamanho da chave. Cada item cita documentos oficiais, consultados na data indicada. É uma referência para priorizar a migração, não uma certificação.

## Estabelecimento de chaves

| Algoritmo | Situação quântica | Situação clássica | Substituir por | Prazo |
|---|---|---|---|---|
| RSA | vulnerável | – | ML-KEM-768 (FIPS 203) para estabelecimento de chaves; ML-DSA-65 (FIPS 204) para assinaturas | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| ECDH | vulnerável | – | X25519MLKEM768 (híbrido) agora; ML-KEM-768 (FIPS 203) onde a política exigir pós-quântico puro | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| X25519 | vulnerável | aceitável | X25519MLKEM768 (híbrido) agora; ML-KEM-768 (FIPS 203) onde a política exigir pós-quântico puro | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| X448 | vulnerável | aceitável | X25519MLKEM768 (híbrido) agora; ML-KEM-768 (FIPS 203) onde a política exigir pós-quântico puro | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| DH | vulnerável | – | X25519MLKEM768 (híbrido) agora; ML-KEM-768 (FIPS 203) onde a política exigir pós-quântico puro | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| X25519MLKEM768 | híbrido | aceitável | – | – |
| SecP256r1MLKEM768 | híbrido | aceitável | – | – |
| SecP384r1MLKEM1024 | híbrido | aceitável | – | – |
| mlkem768x25519-sha256 | híbrido | aceitável | – | – |
| sntrup761x25519-sha512 | híbrido | aceitável | – | – |
| ML-KEM | seguro | aceitável | – | – |
| HQC | seguro | – | – | – |

- **RSA**. Também reconhece: `rsaEncryption`, `RSAES-OAEP`, `RSAES-PKCS1-v1_5`, `PKCS1_OAEP`, `PKCS1_v1_5`, `RSACryptoServiceProvider`, `RsaPrivateKey`, `RsaPublicKey`, `genrsa`. Variantes: `RSA-OAEP` (OAEP with SHA-1), `RSA-OAEP-256` (OAEP with SHA-256), `RSA1_5` (PKCS #1 v1.5). Família no registro CycloneDX: `RSAES-PKCS1`, `RSAES-OAEP`. OID: `1.2.840.113549.1.1.1`. A força clássica depende do tamanho da chave; o NIST exige pelo menos 2048 bits (SP 800-131A Rev. 2). Fontes: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **ECDH**. Também reconhece: `ECDHE`, `ECDiffieHellman`, `ECDiffieHellmanCng`, `createECDH`, `ECDH_compute_key`. Variantes: `ECDH-ES` (ephemeral-static), `secp256r1` (P-256), `prime256v1` (P-256), `P-256`, `secp384r1` (P-384), `P-384`, `secp521r1` (P-521), `P-521`, `ecdh-sha2-nistp256` (P-256), `ecdh-sha2-nistp384` (P-384), `ecdh-sha2-nistp521` (P-521). Família no registro CycloneDX: `ECDH`. OID: `1.3.132.1.12`. Fontes: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/).
- **X25519**. Também reconhece: `Curve25519`, `x25519_dalek`, `X25519PrivateKey`, `X25519PublicKey`, `EVP_PKEY_X25519`. Família no registro CycloneDX: `ECDH`. OID: `1.3.101.110`. Fontes: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748), [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024).
- **X448**. Também reconhece: `Curve448`, `EVP_PKEY_X448`. Família no registro CycloneDX: `ECDH`. OID: `1.3.101.111`. Fontes: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748), [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **DH**. Também reconhece: `DHE`, `FFDH`, `DiffieHellman`, `createDiffieHellman`, `createDiffieHellmanGroup`, `EVP_PKEY_DH`, `DH_generate_key`, `DH_generate_parameters`, `DH_generate_parameters_ex`, `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group-exchange-sha256`. Variantes: `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192`. Família no registro CycloneDX: `FFDH`. OID: `1.2.840.10046.2.1`. A força clássica depende do tamanho do grupo; o NIST exige pelo menos 2048 bits (SP 800-131A Rev. 2). Fontes: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **X25519MLKEM768**. Fora do registro CycloneDX: Combinação de dois algoritmos; o registro lista os componentes, não a combinação. Fontes: [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748).
- **SecP256r1MLKEM768**. Fora do registro CycloneDX: Combinação de dois algoritmos; o registro lista os componentes, não a combinação. Fontes: [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- **SecP384r1MLKEM1024**. Fora do registro CycloneDX: Combinação de dois algoritmos; o registro lista os componentes, não a combinação. Fontes: [RFC 10024](https://datatracker.ietf.org/doc/html/rfc10024), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- **mlkem768x25519-sha256**. Fora do registro CycloneDX: Combinação de dois algoritmos; o registro lista os componentes, não a combinação. Troca de chaves do SSH que combina ML-KEM-768 com X25519. Fontes: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748).
- **sntrup761x25519-sha512**. Também reconhece: `sntrup761x25519-sha512@openssh.com`. Fora do registro CycloneDX: Combinação de dois algoritmos; o registro lista os componentes, não a combinação. Troca de chaves do SSH que combina Streamlined NTRU Prime com X25519. A parte pós-quântica não é padrão do NIST; o mlkem768x25519-sha256 usa ML-KEM (FIPS 203). Fontes: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748).
- **ML-KEM**. Variantes: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`. Família no registro CycloneDX: `ML-KEM`. OID: `2.16.840.1.101.3.4.4.3` (ML-KEM-1024), `2.16.840.1.101.3.4.4.1` (ML-KEM-512), `2.16.840.1.101.3.4.4.2` (ML-KEM-768). Fontes: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
- **HQC**. Variantes: `HQC-128`, `HQC-192`, `HQC-256`. Fora do registro CycloneDX: Não consta em cryptography-defs.json (CycloneDX 1.7.2); o NIST o selecionou em 2025 e o padrão está em elaboração. Escolhido pelo NIST em 2025 como segundo KEM pós-quântico, reserva do ML-KEM; o padrão (FIPS 207) não estava final na consulta, então ainda não é aprovado. Fontes: [NIST Selects HQC as Fifth Algorithm for Post-Quantum Encryption (2025-03-11)](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).

## Assinaturas

| Algoritmo | Situação quântica | Situação clássica | Substituir por | Prazo |
|---|---|---|---|---|
| RSA | vulnerável | – | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| ECDSA | vulnerável | – | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| EdDSA | vulnerável | aceitável | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração | deprecated após 2030, proibido após 2035 (NIST IR 8547) |
| DSA | vulnerável | obsoleto | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração | – |
| ML-DSA | seguro | aceitável | – | – |
| SLH-DSA | seguro | aceitável | – | – |
| FN-DSA | seguro | – | – | – |

- **RSA**. Também reconhece: `ssh-rsa`, `RSASSA-PKCS1-v1_5`, `RSASSA-PSS`. Variantes: `RS256` (PKCS #1 v1.5 with SHA-256), `RS384` (PKCS #1 v1.5 with SHA-384), `RS512` (PKCS #1 v1.5 with SHA-512), `PS256` (PSS with SHA-256), `PS384` (PSS with SHA-384), `PS512` (PSS with SHA-512), `RSA-PSS` (PSS), `SHA1withRSA` (PKCS #1 v1.5 with SHA-1), `SHA224withRSA` (PKCS #1 v1.5 with SHA-224), `SHA256withRSA` (PKCS #1 v1.5 with SHA-256), `SHA384withRSA` (PKCS #1 v1.5 with SHA-384), `SHA512withRSA` (PKCS #1 v1.5 with SHA-512), `RSA-SHA1` (PKCS #1 v1.5 with SHA-1), `RSA-SHA256` (PKCS #1 v1.5 with SHA-256), `RSA-SHA384` (PKCS #1 v1.5 with SHA-384), `RSA-SHA512` (PKCS #1 v1.5 with SHA-512). Família no registro CycloneDX: `RSASSA-PKCS1`, `RSASSA-PSS`. OID: `1.2.840.113549.1.1.1`. A força clássica depende do tamanho da chave; o NIST exige pelo menos 2048 bits (SP 800-131A Rev. 2). Fontes: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **ECDSA**. Também reconhece: `EC`. Variantes: `ES256` (P-256 with SHA-256), `ES384` (P-384 with SHA-384), `ES512` (P-521 with SHA-512), `secp256r1` (P-256), `prime256v1` (P-256), `P-256`, `ECDSA P-256` (P-256), `ecdsa-sha2-nistp256` (P-256), `secp384r1` (P-384), `P-384`, `ECDSA P-384` (P-384), `ecdsa-sha2-nistp384` (P-384), `secp521r1` (P-521), `P-521`, `ECDSA P-521` (P-521), `ecdsa-sha2-nistp521` (P-521), `secp256k1`, `SHA1withECDSA` (SHA-1), `SHA224withECDSA` (SHA-224), `SHA256withECDSA` (SHA-256), `SHA384withECDSA` (SHA-384), `SHA512withECDSA` (SHA-512), `ECDSA-SHA256` (SHA-256), `ECDSA-SHA384` (SHA-384), `ECDSA-SHA512` (SHA-512). Família no registro CycloneDX: `ECDSA`. OID: `1.2.840.10045.2.1`. Fontes: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), [RFC 7518](https://www.rfc-editor.org/info/rfc7518/).
- **EdDSA**. Variantes: `Ed25519`, `ssh-ed25519` (Ed25519), `Ed448`. Família no registro CycloneDX: `EdDSA`. OID: `1.3.101.112` (Ed25519), `1.3.101.113` (Ed448). Fontes: [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032), [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037), [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **DSA**. Também reconhece: `ssh-dss`. Variantes: `SHA1withDSA` (SHA-1), `SHA224withDSA` (SHA-224), `SHA256withDSA` (SHA-256). Família no registro CycloneDX: `DSA`. OID: `1.2.840.10040.4.1`. O FIPS 186-5 não aprova mais o DSA para gerar assinaturas; ele fica só para verificar assinaturas existentes. Fontes: [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf).
- **ML-DSA**. Variantes: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`. Família no registro CycloneDX: `ML-DSA`. OID: `2.16.840.1.101.3.4.3.17` (ML-DSA-44), `2.16.840.1.101.3.4.3.18` (ML-DSA-65), `2.16.840.1.101.3.4.3.19` (ML-DSA-87). Fontes: [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
- **SLH-DSA**. Variantes: `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-192s`, `SLH-DSA-SHA2-192f`, `SLH-DSA-SHA2-256s`, `SLH-DSA-SHA2-256f`, `SLH-DSA-SHAKE-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHAKE-192s`, `SLH-DSA-SHAKE-192f`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`. Família no registro CycloneDX: `SLH-DSA`. OID: `2.16.840.1.101.3.4.3.21` (SLH-DSA-SHA2-128f), `2.16.840.1.101.3.4.3.20` (SLH-DSA-SHA2-128s), `2.16.840.1.101.3.4.3.23` (SLH-DSA-SHA2-192f), `2.16.840.1.101.3.4.3.22` (SLH-DSA-SHA2-192s), `2.16.840.1.101.3.4.3.25` (SLH-DSA-SHA2-256f), `2.16.840.1.101.3.4.3.24` (SLH-DSA-SHA2-256s), `2.16.840.1.101.3.4.3.27` (SLH-DSA-SHAKE-128f), `2.16.840.1.101.3.4.3.26` (SLH-DSA-SHAKE-128s), `2.16.840.1.101.3.4.3.29` (SLH-DSA-SHAKE-192f), `2.16.840.1.101.3.4.3.28` (SLH-DSA-SHAKE-192s), `2.16.840.1.101.3.4.3.31` (SLH-DSA-SHAKE-256f), `2.16.840.1.101.3.4.3.30` (SLH-DSA-SHAKE-256s). Fontes: [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
- **FN-DSA**. Também reconhece: `Falcon`. Variantes: `FN-DSA-512`, `FN-DSA-1024`, `Falcon-512` (FN-DSA-512), `Falcon-1024` (FN-DSA-1024). Fora do registro CycloneDX: Não consta em cryptography-defs.json (CycloneDX 1.7.2); o padrão (FIPS 206) está em elaboração. Falcon, que o NIST vai publicar como FN-DSA no FIPS 206; o padrão estava em desenvolvimento na consulta, então ainda não é aprovado. Fontes: [NIST Post-Quantum Cryptography Standardization (project page; FIPS 206 for FN-DSA in development)](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization).

## Cifras

| Algoritmo | Situação quântica | Situação clássica | Substituir por | Prazo |
|---|---|---|---|---|
| AES-128 | enfraquecido | aceitável | AES-256 para dados que precisam ficar confidenciais por décadas | – |
| AES-192 | seguro | aceitável | – | – |
| AES-256 | seguro | aceitável | – | – |
| ChaCha20-Poly1305 | seguro | aceitável | – | – |
| 3DES | enfraquecido | quebrado | AES-256-GCM ou ChaCha20-Poly1305 | – |
| DES | enfraquecido | quebrado | AES-256-GCM ou ChaCha20-Poly1305 | – |
| RC4 | enfraquecido | quebrado | AES-256-GCM ou ChaCha20-Poly1305 | – |
| RC2 | enfraquecido | obsoleto | AES-256-GCM ou ChaCha20-Poly1305 | – |
| Blowfish | enfraquecido | obsoleto | AES-256-GCM ou ChaCha20-Poly1305 | – |

- **AES-128**. Variantes: `AES-128-GCM` (GCM), `A128GCM` (GCM), `AES-128-CBC` (CBC), `AES-128-CTR` (CTR), `A128KW` (key wrap), `A128CBC-HS256` (CBC with HMAC-SHA-256). Família no registro CycloneDX: `AES`. O algoritmo de Grover reduz o custo da busca de chave em teoria, por isso aparece como enfraquecido, e não vulnerável. O NIST continua aprovando o AES-128 e usa a busca de chave nele para definir a categoria 1 de segurança pós-quântica (NIST IR 8547). Fontes: [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **AES-192**. Variantes: `AES-192-GCM` (GCM), `A192GCM` (GCM), `AES-192-CBC` (CBC), `A192KW` (key wrap), `A192CBC-HS384` (CBC with HMAC-SHA-384). Família no registro CycloneDX: `AES`. Fontes: [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final).
- **AES-256**. Variantes: `AES-256-GCM` (GCM), `A256GCM` (GCM), `AES-256-CBC` (CBC), `AES-256-CTR` (CTR), `A256KW` (key wrap), `A256CBC-HS512` (CBC with HMAC-SHA-512). Família no registro CycloneDX: `AES`. Fontes: [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final).
- **ChaCha20-Poly1305**. Família no registro CycloneDX: `ChaCha20`. OID: `1.2.840.113549.1.9.16.3.18`. Fontes: [RFC 8439](https://www.rfc-editor.org/info/rfc8439/).
- **3DES**. Também reconhece: `TDEA`, `TripleDES`, `DESede`, `DES-EDE3`, `DES-EDE-CBC`, `DES-EDE3-CBC`. Família no registro CycloneDX: `3DES`. Proibido para cifrar depois de 2023 (SP 800-131A Rev. 2); o bloco de 64 bits limita quantos dados uma chave pode proteger. Fontes: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **DES**. Também reconhece: `DES-CBC`, `DES-ECB`, `DES-CFB`, `DES-OFB`. Família no registro CycloneDX: `DES`. O FIPS 46-3 foi retirado em 2005; uma chave de 56 bits cai por busca exaustiva. Fontes: [FIPS 46-3](https://csrc.nist.gov/pubs/fips/46-3/final).
- **RC4**. Também reconhece: `ARC4`, `ARCFOUR`. Família no registro CycloneDX: `RC4`. OID: `1.2.840.113549.3.4`. Proibido em todas as versões do TLS (RFC 7465). Fontes: [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465.html).
- **RC2**. Também reconhece: `RC2-CBC`. Família no registro CycloneDX: `RC2`. Não está entre as cifras de bloco aprovadas pelo NIST (SP 800-131A Rev. 2); o bloco de 64 bits limita quantos dados uma chave pode proteger. Fontes: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **Blowfish**. Também reconhece: `BF-CBC`. Família no registro CycloneDX: `Blowfish`. Não está entre as cifras de bloco aprovadas pelo NIST (SP 800-131A Rev. 2); o bloco de 64 bits limita quantos dados uma chave pode proteger. Fontes: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).

## Modos de cifra

| Algoritmo | Situação quântica | Situação clássica | Substituir por | Prazo |
|---|---|---|---|---|
| ECB | – | quebrado | Um AEAD: AES-256-GCM ou ChaCha20-Poly1305 | – |

- **ECB**. Também reconhece: `EcbMode`. Fora do registro CycloneDX: Um modo de operação, não um algoritmo; o registro nomeia os modos dentro dos padrões das cifras de bloco. Blocos iguais de texto claro geram blocos iguais de texto cifrado, então os padrões dos dados continuam visíveis. Fontes: [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final).

## Funções de hash

| Algoritmo | Situação quântica | Situação clássica | Substituir por | Prazo |
|---|---|---|---|---|
| MD4 | enfraquecido | quebrado | SHA-256 ou mais forte (SHA-2, SHA-3); um KDF de senha para senhas | – |
| MD5 | enfraquecido | quebrado | SHA-256 ou mais forte (SHA-2, SHA-3); um KDF de senha para senhas | – |
| SHA-1 | enfraquecido | quebrado | SHA-256 ou mais forte (SHA-2, SHA-3); um KDF de senha para senhas | – |
| SHA-256 | enfraquecido | aceitável | – | – |
| SHA-384 | seguro | aceitável | – | – |
| SHA-512 | seguro | aceitável | – | – |
| SHA3-256 | enfraquecido | aceitável | – | – |
| SHA3-384 | seguro | aceitável | – | – |
| SHA3-512 | seguro | aceitável | – | – |

- **MD4**. Família no registro CycloneDX: `MD4`. OID: `1.2.840.113549.2.4`. Fontes: [RFC 6150](https://www.rfc-editor.org/rfc/rfc6150.html).
- **MD5**. Família no registro CycloneDX: `MD5`. OID: `1.2.840.113549.2.5`. Inaceitável onde é preciso resistência a colisão, como em assinaturas digitais (RFC 6151). Fontes: [RFC 6151](https://datatracker.ietf.org/doc/html/rfc6151).
- **SHA-1**. Família no registro CycloneDX: `SHA-1`. OID: `1.3.14.3.2.26`. Proibido para gerar assinaturas digitais; permitido só para verificar assinaturas existentes (SP 800-131A Rev. 2). Fontes: [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final).
- **SHA-256**. Também reconhece: `SHA2-256`. Família no registro CycloneDX: `SHA-2`. OID: `2.16.840.1.101.3.4.2.1`. A busca quântica reduz o custo de achar colisões em teoria, por isso aparece como enfraquecido, e não vulnerável. O NIST continua aprovando o SHA-256 e usa a busca de colisão nele para definir a categoria 2 de segurança pós-quântica (NIST IR 8547). Fontes: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
- **SHA-384**. Também reconhece: `SHA2-384`. Família no registro CycloneDX: `SHA-2`. OID: `2.16.840.1.101.3.4.2.2`. Fontes: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).
- **SHA-512**. Também reconhece: `SHA2-512`. Família no registro CycloneDX: `SHA-2`. OID: `2.16.840.1.101.3.4.2.3`. Fontes: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).
- **SHA3-256**. Família no registro CycloneDX: `SHA-3`. OID: `2.16.840.1.101.3.4.2.8`. Mesmo tamanho de saída do SHA-256, então aparece do mesmo jeito: enfraquecido em teoria, ainda aprovado. Fontes: [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).
- **SHA3-384**. Família no registro CycloneDX: `SHA-3`. OID: `2.16.840.1.101.3.4.2.9`. Fontes: [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).
- **SHA3-512**. Família no registro CycloneDX: `SHA-3`. OID: `2.16.840.1.101.3.4.2.10`. Fontes: [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).

## Protocolos

| Algoritmo | Situação quântica | Situação clássica | Substituir por | Prazo |
|---|---|---|---|---|
| SSL 2.0 | – | quebrado | TLS 1.3 (no mínimo TLS 1.2) | – |
| SSL 3.0 | – | quebrado | TLS 1.3 (no mínimo TLS 1.2) | – |
| TLS 1.0 | – | obsoleto | TLS 1.3 (no mínimo TLS 1.2) | – |
| TLS 1.1 | – | obsoleto | TLS 1.3 (no mínimo TLS 1.2) | – |

- **SSL 2.0**. Também reconhece: `SSLv2`, `SSL2`, `SSL2_VERSION`. Fora do registro CycloneDX: Uma versão de protocolo, não um algoritmo; o registro não tem protocolos (eles são descritos por protocolProperties). Fontes: [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html).
- **SSL 3.0**. Também reconhece: `SSLv3`, `SSL3`, `SSL3_VERSION`, `VersionSSL30`. Fora do registro CycloneDX: Uma versão de protocolo, não um algoritmo; o registro não tem protocolos (eles são descritos por protocolProperties). Não deve ser usado (RFC 7568). Fontes: [RFC 7568](https://datatracker.ietf.org/doc/html/rfc7568).
- **TLS 1.0**. Também reconhece: `TLSv1`, `TLSv1.0`, `TLS1`, `TLS1_VERSION`, `VersionTLS10`. Fora do registro CycloneDX: Uma versão de protocolo, não um algoritmo; o registro não tem protocolos (eles são descritos por protocolProperties). Não deve ser usado (RFC 8996). Fontes: [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html).
- **TLS 1.1**. Também reconhece: `TLSv1.1`, `TLS1_1_VERSION`, `VersionTLS11`. Fora do registro CycloneDX: Uma versão de protocolo, não um algoritmo; o registro não tem protocolos (eles são descritos por protocolProperties). Não deve ser usado (RFC 8996). Fontes: [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html).

## Fontes

| Documento | Consultado em |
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
