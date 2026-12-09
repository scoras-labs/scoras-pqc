# Regras de detecção

<!-- Gerado a partir de `src/catalog.rs` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar o catálogo, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

O Scoras PQC traz **29 regras**: 22 para `scan` (estática, offline), 4 para `tls` e 3 para `ssh` (sondas ao vivo).

Severidade indica prioridade de migração, não explorabilidade. Em cada nível, o estabelecimento de chaves exposto a coletar-agora-decifrar-depois aparece primeiro. A confiança reflete o método de detecção (alta: handshake medido, chamada resolvida pela árvore sintática, ou chave ou certificado lido do próprio arquivo; média: padrão específico; baixa: heurística) e nunca muda a severidade usada pelo `--fail-on`. A família agrupa as regras como `domínio.tema`. As situações quântica e clássica aparecem quando valem para tudo o que a regra encontra; o prazo é a data de transição publicada. Um achado cujo trecho encontrado cita um algoritmo do [catálogo de algoritmos](ALGORITMOS.md) recebe a classificação desse algoritmo. A detecção é por padrões de texto e tem falsos positivos; achados podem ser suprimidos com um arquivo `.pqcignore` (veja [USAGE.md](../USAGE.md#ignoring-findings-pqcignore)). Segredos e chaves fixas em caminhos de teste (`tests/`, `test_*`, `*.spec.*` e semelhantes) mantêm o id da regra, mas aparecem na categoria `secret-in-test` com severidade baixa.

## Índice

| Regra | Categoria | Severidade | CWE | Comando |
|---|---|---|---|---|
| [`rsa`](#rsa) | Criptografia vulnerável ao quântico | Alta | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`ecdh-dh`](#ecdh-dh) | Criptografia vulnerável ao quântico | Alta | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`ecdsa-eddsa-dsa`](#ecdsa-eddsa-dsa) | Criptografia vulnerável ao quântico | Média | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`classical-certificate`](#classical-certificate) | Criptografia vulnerável ao quântico | Média | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`classical-public-key`](#classical-public-key) | Criptografia vulnerável ao quântico | Média | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`tls-no-hybrid-kex`](#tls-no-hybrid-kex) | Criptografia vulnerável ao quântico | Alta | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `tls` |
| [`ssh-no-hybrid-kex`](#ssh-no-hybrid-kex) | Criptografia vulnerável ao quântico | Alta | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `ssh` |
| [`private-key-block`](#private-key-block) | Segredos | Alta | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | `scan` |
| [`aws-access-key-id`](#aws-access-key-id) | Segredos | Alta | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `scan` |
| [`secret-in-config`](#secret-in-config) | Segredos | Alta | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `scan` |
| [`hardcoded-secret`](#hardcoded-secret) | Segredos | Alta | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | `scan` |
| [`hardcoded-key-or-nonce`](#hardcoded-key-or-nonce) | Chaves e nonces fixos | Alta | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | `scan` |
| [`hardcoded-key-bytes`](#hardcoded-key-bytes) | Chaves e nonces fixos | Alta | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) | `scan` |
| [`weak-cipher`](#weak-cipher) | Algoritmos fracos ou legados | Alta | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`ecb-mode`](#ecb-mode) | Algoritmos fracos ou legados | Alta | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`weak-hash`](#weak-hash) | Algoritmos fracos ou legados | Média | [CWE-328](https://cwe.mitre.org/data/definitions/328.html) | `scan` |
| [`cbc-ctr-without-mac`](#cbc-ctr-without-mac) | Cifragem sem autenticação | Média | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) | `scan` |
| [`fake-pqc`](#fake-pqc) | Alegações pós-quânticas não verificadas | Média | nenhum | `scan` |
| [`tls-verification-disabled`](#tls-verification-disabled) | Configuração de TLS e SSH | Alta | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | `scan` |
| [`curl-insecure`](#curl-insecure) | Configuração de TLS e SSH | Média | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | `scan` |
| [`tls-legacy-version`](#tls-legacy-version) | Configuração de TLS e SSH | Média | [CWE-326](https://cwe.mitre.org/data/definitions/326.html) | `scan` |
| [`pqc-blocked-by-config`](#pqc-blocked-by-config) | Configuração de TLS e SSH | Média | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) | `scan` |
| [`weak-randomness`](#weak-randomness) | Aleatoriedade fraca | Média | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) | `scan` |
| [`tls-certificate-expiring`](#tls-certificate-expiring) | Operação de endpoints TLS | Média | nenhum | `tls` |
| [`tls-unreachable`](#tls-unreachable) | Operação de endpoints TLS | Info | nenhum | `tls` |
| [`ssh-unreachable`](#ssh-unreachable) | Operação de endpoints TLS | Info | nenhum | `ssh` |
| [`pqc-adoption`](#pqc-adoption) | Sinais pós-quânticos | Info | nenhum | `scan` |
| [`tls-hybrid-kex`](#tls-hybrid-kex) | Sinais pós-quânticos | Info | nenhum | `tls` |
| [`ssh-hybrid-kex`](#ssh-hybrid-kex) | Sinais pós-quânticos | Info | nenhum | `ssh` |

## Regras por categoria

### Criptografia vulnerável ao quântico

Criptografia RSA, de curvas elípticas e Diffie-Hellman que um computador quântico criptograficamente relevante quebra. O estabelecimento de chaves vem primeiro (coletar agora, decifrar depois); as assinaturas vêm depois.

#### `rsa`

**RSA: geração de chave, cifragem ou transporte de chave**

- Severidade: Alta · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `pqc.key-establishment` · Confiança: Média · Situação quântica: vulnerável · Substituir por: ML-KEM-768 (FIPS 203) para estabelecimento de chaves; ML-DSA-65 (FIPS 204) para assinaturas · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/rsa/`](../../tests/fixtures/rules/rsa/)
- Correção: O RSA é quebrado pelo algoritmo de Shor. O NIST IR 8547 o torna deprecated após 2030 e proibido após 2035. Para estabelecimento de chaves, migre para ML-KEM-768 (FIPS 203), primeiro em modo híbrido com X25519 onde o protocolo permitir; para assinaturas, planeje ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205). Comece pelos dados que precisam ficar sigilosos além de 2030 (coletar agora, decifrar depois).
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final)

#### `ecdh-dh`

**Acordo de chaves clássico (ECDH, X25519, X448, DH)**

- Severidade: Alta · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `pqc.key-establishment` · Confiança: Média · Situação quântica: vulnerável · Substituir por: X25519MLKEM768 (híbrido) agora; ML-KEM-768 (FIPS 203) onde a política exigir pós-quântico puro · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/ecdh-dh/`](../../tests/fixtures/rules/ecdh-dh/)
- Correção: O Diffie-Hellman de curvas elípticas e de corpo finito é quebrado pelo algoritmo de Shor, e o tráfego gravado hoje pode ser decifrado depois. O NIST IR 8547 os torna deprecated após 2030 e proibidos após 2035. Adote o híbrido X25519MLKEM768 (ML-KEM-768 do FIPS 203 combinado com X25519) no TLS 1.3 e mlkem768x25519-sha256 no SSH; passe para ML-KEM puro onde a política exigir. Combinadores híbridos estão no SP 800-227 e no SP 800-56C.
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final) · [NIST SP 800-56C Rev. 2 (key derivation, hybrid combiners)](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final)

#### `ecdsa-eddsa-dsa`

**Assinatura digital clássica (ECDSA, EdDSA, DSA, assinaturas RSA, curvas ECC)**

- Severidade: Média · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `pqc.signature` · Confiança: Média · Situação quântica: vulnerável · Substituir por: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/ecdsa-eddsa-dsa/`](../../tests/fixtures/rules/ecdsa-eddsa-dsa/)
- Correção: Assinaturas vulneráveis ao quântico podem ser forjadas quando existir um computador quântico criptograficamente relevante. Assinaturas passadas não ficam expostas retroativamente, por isso a prioridade é menor que a do estabelecimento de chaves. O NIST IR 8547 torna ECDSA, EdDSA e assinaturas RSA deprecated após 2030 e proibidos após 2035; a geração de assinaturas DSA já é proibida. Planeje ML-DSA (FIPS 204) como substituto geral, SLH-DSA (FIPS 205) para raízes de longa duração e LMS/XMSS (SP 800-208) para assinatura de firmware.
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) · [NIST SP 800-208 (LMS/XMSS)](https://csrc.nist.gov/pubs/sp/800/208/final)

#### `classical-certificate`

**Certificado ou pedido de certificado com chave ou assinatura vulnerável ao quântico**

- Severidade: Média · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `pqc.certificate` · Confiança: Alta · Situação quântica: vulnerável · Substituir por: Certificado ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) para raízes de longa duração · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/classical-certificate/`](../../tests/fixtures/rules/classical-certificate/)
- Correção: A chave do certificado ou a assinatura sobre ele usa RSA, curvas elípticas ou DSA, que um computador quântico criptograficamente relevante quebra: certificados poderiam então ser forjados. O NIST IR 8547 torna esses algoritmos deprecated após 2030 e proibidos após 2035, então um certificado válido além dessas datas precisa ser trocado antes de expirar; o achado informa a data de expiração. Descubra onde o certificado é usado, mantenha prazos de validade curtos e planeje a reemissão com ML-DSA (FIPS 204) conforme os clientes e a autoridade certificadora ganharem suporte.
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)

#### `classical-public-key`

**Chave pública vulnerável ao quântico em arquivo**

- Severidade: Média · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `pqc.public-key` · Confiança: Alta · Situação quântica: vulnerável · Substituir por: ML-DSA-65 (FIPS 204) para assinaturas; ML-KEM-768 (FIPS 203) para estabelecimento de chaves · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/classical-public-key/`](../../tests/fixtures/rules/classical-public-key/)
- Correção: O arquivo contém uma chave pública RSA, de curva elíptica, DSA ou Diffie-Hellman (PEM, DER, JSON Web Key ou OpenSSH). Um computador quântico criptograficamente relevante poderia derivar dela a chave privada e então forjar assinaturas ou, se a chave serve ao estabelecimento de chaves, decifrar tráfego gravado. O NIST IR 8547 torna esses algoritmos deprecated após 2030 e proibidos após 2035. Descubra o que a chave protege e planeje a troca: ML-DSA (FIPS 204) para assinaturas, ML-KEM (FIPS 203) para estabelecimento de chaves.
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)

#### `tls-no-hybrid-kex`

**Endpoint negociou troca de chaves clássica**

- Severidade: Alta · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `tls`
- Família: `pqc.key-establishment` · Confiança: Alta · Situação quântica: vulnerável · Substituir por: X25519MLKEM768 no TLS 1.3 (mlkem768x25519-sha256 no SSH) · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Correção: O cliente ofereceu X25519MLKEM768 primeiro e o servidor escolheu um grupo clássico, então o tráfego gravado fica exposto a coletar agora, decifrar depois. Habilite X25519MLKEM768 no servidor ou no terminador TLS (CDN, balanceador, proxy reverso) e mantenha um grupo clássico como alternativa para clientes antigos. É uma lacuna de prontidão, não uma vulnerabilidade explorável hoje.
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `ssh-no-hybrid-kex`

**Servidor SSH não oferece troca de chaves híbrida pós-quântica**

- Severidade: Alta · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `ssh`
- Família: `pqc.key-establishment` · Confiança: Alta · Situação quântica: vulnerável · Substituir por: mlkem768x25519-sha256 (RFC 10042) ou sntrup761x25519-sha512 (RFC 9941) no SSH · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Correção: A lista de troca de chaves do servidor tem só métodos clássicos (curve25519-sha256, ecdh-sha2-*, diffie-hellman-*), então sessões SSH gravadas hoje ficam expostas a coletar agora, decifrar depois. Habilite um método híbrido e coloque-o primeiro: mlkem768x25519-sha256 (RFC 10042; ML-KEM-768 do FIPS 203 com X25519) ou sntrup761x25519-sha512 (RFC 9941; implementações anteriores o anunciam também como sntrup761x25519-sha512@openssh.com). No OpenSSH, atualize para uma versão que ofereça um deles e mantenha um método clássico depois dele como alternativa para clientes antigos. A sonda lê o que o servidor oferece, não o que um cliente específico negocia. É uma lacuna de prontidão, não uma vulnerabilidade explorável hoje.
- Referências: [RFC 10042 (SSH hybrid key exchange with ML-KEM)](https://www.rfc-editor.org/rfc/rfc10042.html) · [RFC 9941 (SSH key exchange sntrup761x25519-sha512)](https://www.rfc-editor.org/rfc/rfc9941.html) · [RFC 4253 (SSH transport layer protocol)](https://www.rfc-editor.org/rfc/rfc4253.html) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)


### Segredos

Senhas, tokens, chaves de API e chaves privadas escritos no código ou na configuração. Os valores são sempre ocultados nos relatórios.

#### `private-key-block`

**Chave privada no código, na configuração ou em arquivo de chave**

- Severidade: Alta · CWE: [CWE-321](https://cwe.mitre.org/data/definitions/321.html) · Comando: `scan`
- Família: `secret.private-key` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/private-key-block/`](../../tests/fixtures/rules/private-key-block/)
- Correção: Remova a chave do repositório e faça a rotação: ela continua no histórico de versões e deve ser tratada como comprometida. Carregue chaves em tempo de execução a partir de um cofre de segredos, KMS ou HSM (NIST SP 800-57 Parte 1).
- Referências: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

#### `aws-access-key-id`

**ID de chave de acesso da AWS**

- Severidade: Alta · CWE: [CWE-798](https://cwe.mitre.org/data/definitions/798.html) · Comando: `scan`
- Família: `secret.credential` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/aws-access-key-id/`](../../tests/fixtures/rules/aws-access-key-id/)
- Correção: Desative e faça a rotação da chave no IAM e depois remova-a do código e do histórico. Prefira credenciais de curta duração (papéis IAM, federação OIDC) a chaves estáticas.
- Referências: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

#### `secret-in-config`

**Credencial em arquivo de configuração (inclusive de servidores MCP)**

- Severidade: Alta · CWE: [CWE-798](https://cwe.mitre.org/data/definitions/798.html) · Comando: `scan`
- Família: `secret.credential` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/secret-in-config/`](../../tests/fixtures/rules/secret-in-config/)
- Correção: Referencie o valor a partir de uma variável de ambiente ou de um cofre de segredos em vez de escrevê-lo no arquivo, e faça a rotação da credencial exposta.
- Referências: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

#### `hardcoded-secret`

**Senha, token ou chave de API fixos no código**

- Severidade: Alta · CWE: [CWE-798](https://cwe.mitre.org/data/definitions/798.html) · Comando: `scan`
- Família: `secret.credential` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/hardcoded-secret/`](../../tests/fixtures/rules/hardcoded-secret/)
- Correção: Tire o valor do código (variável de ambiente, cofre de segredos), faça a rotação e remova-o do histórico se o repositório já foi compartilhado.
- Referências: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)


### Chaves e nonces fixos

Chaves, IVs, nonces, salts ou seeds fixos embutidos no código.

#### `hardcoded-key-or-nonce`

**Chave, IV, nonce, salt ou seed fixos no código (hexadecimal)**

- Severidade: Alta · CWE: [CWE-321](https://cwe.mitre.org/data/definitions/321.html) · Comando: `scan`
- Família: `secret.key-material` · Confiança: Baixa
- Fixtures: [`tests/fixtures/rules/hardcoded-key-or-nonce/`](../../tests/fixtures/rules/hardcoded-key-or-nonce/)
- Correção: Gere chaves com um gerador aleatório aprovado (SP 800-90A) e guarde-as em KMS ou HSM. Nunca reutilize nonce ou IV fixos: com AES-GCM ou ChaCha20-Poly1305 um nonce repetido quebra a confidencialidade e a integridade.
- Referências: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)

#### `hardcoded-key-bytes`

**Material de chave fixo no código (vetor de bytes)**

- Severidade: Alta · CWE: [CWE-321](https://cwe.mitre.org/data/definitions/321.html) · Comando: `scan`
- Família: `secret.key-material` · Confiança: Baixa
- Fixtures: [`tests/fixtures/rules/hardcoded-key-bytes/`](../../tests/fixtures/rules/hardcoded-key-bytes/)
- Correção: Gere chaves com um gerador aleatório aprovado (SP 800-90A) e guarde-as em KMS ou HSM. Um vetor de bytes constante (por exemplo 0xAA repetido) usado como chave ou nonce não oferece segurança alguma.
- Referências: [NIST SP 800-57 Part 1 Rev. 5 (key management)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)


### Algoritmos fracos ou legados

RC4, DES, 3DES, Blowfish, modo ECB, MD5 e SHA-1 em contexto de segurança.

#### `weak-cipher`

**Cifra quebrada ou legada (RC4, DES, 3DES, Blowfish, RC2)**

- Severidade: Alta · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `hygiene.cipher` · Confiança: Média · Situação quântica: enfraquecido · Situação clássica: quebrado · Substituir por: AES-256-GCM ou ChaCha20-Poly1305
- Fixtures: [`tests/fixtures/rules/weak-cipher/`](../../tests/fixtures/rules/weak-cipher/)
- Correção: Substitua por AES-256-GCM ou ChaCha20-Poly1305 (Ascon-AEAD128, do SP 800-232, em dispositivos restritos). A cifragem com TDEA (3DES) é proibida pelo NIST desde 2024; DES, RC4, RC2 e Blowfish não são aprovados. O AES-256 também mantém margem confortável contra o algoritmo de Grover.
- Referências: [NIST SP 800-131A Rev. 2 (algorithm transitions)](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-232 (Ascon)](https://csrc.nist.gov/pubs/sp/800/232/final)

#### `ecb-mode`

**Modo de operação ECB**

- Severidade: Alta · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `hygiene.mode` · Confiança: Média · Situação clássica: quebrado · Substituir por: Um AEAD: AES-256-GCM ou ChaCha20-Poly1305
- Fixtures: [`tests/fixtures/rules/ecb-mode/`](../../tests/fixtures/rules/ecb-mode/)
- Correção: O ECB vaza padrões do texto claro. Use um modo AEAD como AES-GCM (SP 800-38D) ou ChaCha20-Poly1305. O SP 800-131A Rev. 3 (rascunho) propõe proibir o ECB para cifragem de dados.
- Referências: [NIST SP 800-38A (block cipher modes)](https://csrc.nist.gov/pubs/sp/800/38/a/final) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-131A Rev. 3, initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)

#### `weak-hash`

**Função de hash fraca (MD5, MD4, SHA-1)**

- Severidade: Média · CWE: [CWE-328](https://cwe.mitre.org/data/definitions/328.html) · Comando: `scan`
- Família: `hygiene.hash` · Confiança: Média · Situação quântica: enfraquecido · Situação clássica: quebrado · Substituir por: SHA-256 ou mais forte (SHA-2, SHA-3); um KDF de senha para senhas
- Fixtures: [`tests/fixtures/rules/weak-hash/`](../../tests/fixtures/rules/weak-hash/)
- Correção: Use SHA-256/384/512 ou SHA-3 para fins de segurança e um KDF de senhas (PBKDF2, scrypt, Argon2) para senhas. O SHA-1 já é proibido para geração de assinaturas digitais; o SP 800-131A Rev. 3 (rascunho) propõe encerrar todo uso de SHA-1 após 2030. Uma linha que mostra uso sem fim de segurança (checksum, ETag, chave de cache, usedforsecurity=False) aparece com severidade info e usage non-security; HMAC, ids de objeto do Git e valores de digest anotados não são reportados.
- Referências: [NIST SP 800-131A Rev. 2 (algorithm transitions)](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST SP 800-131A Rev. 3, initial public draft](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)


### Cifragem sem autenticação

CBC ou CTR sem MAC ou AEAD visível no mesmo arquivo.

#### `cbc-ctr-without-mac`

**Cifragem CBC/CTR sem autenticação visível**

- Severidade: Média · CWE: [CWE-353](https://cwe.mitre.org/data/definitions/353.html) · Comando: `scan`
- Família: `hygiene.mode` · Confiança: Baixa · Substituir por: Um AEAD: AES-256-GCM ou ChaCha20-Poly1305
- Fixtures: [`tests/fixtures/rules/cbc-ctr-without-mac/`](../../tests/fixtures/rules/cbc-ctr-without-mac/)
- Correção: Cifragem sem autenticação permite adulteração e, com CBC, ataques de padding oracle. Prefira um AEAD (AES-GCM, ChaCha20-Poly1305). Se CBC ou CTR precisarem ficar, aplique encrypt-then-MAC com HMAC-SHA-256 e verifique antes de decifrar. O MAC pode estar em outro arquivo, então confirme antes de agir.
- Referências: [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST SP 800-38A (block cipher modes)](https://csrc.nist.gov/pubs/sp/800/38/a/final)


### Alegações pós-quânticas não verificadas

Um arquivo cita um algoritmo pós-quântico, mas nunca o chama.

#### `fake-pqc`

**Algoritmo pós-quântico citado, mas nunca usado**

- Severidade: Média · CWE: nenhum · Comando: `scan`
- Família: `pqc.claim` · Confiança: Baixa
- Fixtures: [`tests/fixtures/rules/fake-pqc/`](../../tests/fixtures/rules/fake-pqc/)
- Correção: O arquivo cita ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC ou seus antecessores, mas não tem chamada de encapsulamento, geração de chave, assinatura ou grupo híbrido. Confirme que o caminho pós-quântico realmente executa (vetores de teste oficiais, interoperabilidade com uma implementação independente) ou corrija a alegação.
- Referências: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)


### Configuração de TLS e SSH

Verificação de certificado desligada, versões de protocolo legadas e listas de grupos que bloqueiam um handshake pós-quântico.

#### `tls-verification-disabled`

**Verificação de certificado TLS desligada**

- Severidade: Alta · CWE: [CWE-295](https://cwe.mitre.org/data/definitions/295.html) · Comando: `scan`
- Família: `transport.verification` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/tls-verification-disabled/`](../../tests/fixtures/rules/tls-verification-disabled/)
- Correção: Reative a verificação de certificado e de nome do host. Para endpoints internos, confie explicitamente numa CA privada em vez de desligar as verificações. Sem verificação, um ataque man-in-the-middle é trivial e qualquer troca de chaves, clássica ou pós-quântica, perde o sentido.
- Referências: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `curl-insecure`

**curl sem verificação de certificado (-k / --insecure)**

- Severidade: Média · CWE: [CWE-295](https://cwe.mitre.org/data/definitions/295.html) · Comando: `scan`
- Família: `transport.verification` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/curl-insecure/`](../../tests/fixtures/rules/curl-insecure/)
- Correção: Remova -k/--insecure e use --cacert com o pacote de CAs correto para hosts internos.
- Referências: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `tls-legacy-version`

**Versão de protocolo legada (SSL 2/3, TLS 1.0/1.1)**

- Severidade: Média · CWE: [CWE-326](https://cwe.mitre.org/data/definitions/326.html) · Comando: `scan`
- Família: `transport.version` · Confiança: Média · Situação clássica: obsoleto · Substituir por: TLS 1.3 (no mínimo TLS 1.2)
- Fixtures: [`tests/fixtures/rules/tls-legacy-version/`](../../tests/fixtures/rules/tls-legacy-version/)
- Correção: Desative SSL 3.0, TLS 1.0 e TLS 1.1. Exija no mínimo TLS 1.2 e prefira TLS 1.3: a troca de chaves híbrida pós-quântica X25519MLKEM768 só existe no TLS 1.3. Órgãos federais dos EUA devem suportar TLS 1.3 até 2 de janeiro de 2030 (OMB M-26-15, citado no NIST IR 8547).
- Referências: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

#### `pqc-blocked-by-config`

**Lista de troca de chaves fixada só em grupos clássicos**

- Severidade: Média · CWE: [CWE-327](https://cwe.mitre.org/data/definitions/327.html) · Comando: `scan`
- Família: `pqc.key-establishment` · Confiança: Média · Situação quântica: vulnerável · Substituir por: X25519MLKEM768 no TLS 1.3 (mlkem768x25519-sha256 no SSH) · Prazo: deprecated após 2030, proibido após 2035 (NIST IR 8547)
- Fixtures: [`tests/fixtures/rules/pqc-blocked-by-config/`](../../tests/fixtures/rules/pqc-blocked-by-config/)
- Correção: Esta configuração fixa os grupos TLS ou os algoritmos de troca de chaves do SSH em opções clássicas, o que impede um handshake híbrido pós-quântico mesmo quando os dois lados o suportam. Coloque X25519MLKEM768 em primeiro lugar no TLS (suportado por OpenSSL 3.5+, BoringSSL, rustls e Go 1.24+) ou mlkem768x25519-sha256 no SSH (OpenSSH 9.9+), mantendo os grupos clássicos só como alternativa.
- Referências: [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST SP 800-227 (KEM recommendations)](https://csrc.nist.gov/pubs/sp/800/227/final)


### Aleatoriedade fraca

Geradores aleatórios não criptográficos perto de chaves, tokens ou senhas.

#### `weak-randomness`

**Gerador aleatório não criptográfico perto de material de chave**

- Severidade: Média · CWE: [CWE-338](https://cwe.mitre.org/data/definitions/338.html) · Comando: `scan`
- Família: `hygiene.random` · Confiança: Baixa · Situação clássica: quebrado · Substituir por: O CSPRNG do sistema operacional (DRBG do SP 800-90A)
- Fixtures: [`tests/fixtures/rules/weak-randomness/`](../../tests/fixtures/rules/weak-randomness/)
- Correção: Use um gerador criptograficamente seguro: secrets ou os.urandom (Python), crypto.getRandomValues ou crypto.randomBytes (JavaScript), crypto/rand (Go), SecureRandom (Java), OsRng ou getrandom (Rust). O NIST SP 800-90A especifica os DRBGs aprovados.
- Referências: [NIST SP 800-90A Rev. 1 (DRBGs)](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)


### Operação de endpoints TLS

Validade de certificados e acessibilidade dos endpoints testados.

#### `tls-certificate-expiring`

**Certificado vence em até 30 dias**

- Severidade: Média · CWE: nenhum · Comando: `tls`
- Família: `transport.certificate` · Confiança: Alta
- Correção: Renove o certificado e automatize a renovação (por exemplo com ACME) para evitar indisponibilidade.
- Referências: [NIST SP 800-52 Rev. 2 (TLS)](https://csrc.nist.gov/pubs/sp/800/52/r2/final)

#### `tls-unreachable`

**Endpoint inacessível ou handshake falhou**

- Severidade: Info · CWE: nenhum · Comando: `tls`
- Família: `transport.reachability` · Confiança: Alta
- Correção: Confira o nome do host, a porta, o firewall e a cadeia de certificados. O erro registrado tem o detalhe; um navegador falharia da mesma forma. Para endpoints assinados por uma CA interna, passe o certificado dela com --ca.

#### `ssh-unreachable`

**Endpoint SSH inacessível ou lista de troca de chaves não recebida**

- Severidade: Info · CWE: nenhum · Comando: `ssh`
- Família: `transport.reachability` · Confiança: Alta
- Correção: Confira o nome do host, a porta e o firewall, e se a porta fala SSH. O erro registrado tem o detalhe: sem string de identificação, versão de protocolo não suportada, tempo esgotado ou primeiro pacote malformado.
- Referências: [RFC 4253 (SSH transport layer protocol)](https://www.rfc-editor.org/rfc/rfc4253.html)


### Sinais pós-quânticos

Evidência de que criptografia pós-quântica ou híbrida padronizada já está em uso.

#### `pqc-adoption`

**Algoritmo pós-quântico ou híbrido em uso**

- Severidade: Info · CWE: nenhum · Comando: `scan`
- Família: `pqc.adoption` · Confiança: Média
- Fixtures: [`tests/fixtures/rules/pqc-adoption/`](../../tests/fixtures/rules/pqc-adoption/)
- Correção: Informativo. Confira a escolha de parâmetros: o NIST recomenda o ML-KEM-768 como conjunto padrão do ML-KEM (NIST IR 8547).
- Referências: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

#### `tls-hybrid-kex`

**Endpoint negociou a troca de chaves híbrida pós-quântica**

- Severidade: Info · CWE: nenhum · Comando: `tls`
- Família: `pqc.adoption` · Confiança: Alta · Situação quântica: híbrido · Situação clássica: aceitável
- Correção: Informativo: todas as rodadas com sucesso negociaram X25519MLKEM768. A assinatura do certificado ainda é clássica; certificados pós-quânticos (ML-DSA) ainda não estão implantados na Web PKI pública.
- Referências: [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)

#### `ssh-hybrid-kex`

**Servidor SSH oferece troca de chaves híbrida pós-quântica**

- Severidade: Info · CWE: nenhum · Comando: `ssh`
- Família: `pqc.adoption` · Confiança: Alta · Situação quântica: híbrido · Situação clássica: aceitável
- Correção: Informativo: a lista de troca de chaves do servidor tem um método híbrido (mlkem768x25519-sha256 ou sntrup761x25519-sha512). Se uma sessão o usa depende do cliente, que precisa oferecer o mesmo método; confira se o método híbrido vem antes dos clássicos. As chaves de host ainda são assinaturas clássicas; ainda não há algoritmo de chave de host SSH pós-quântico padronizado.
- Referências: [RFC 10042 (SSH hybrid key exchange with ML-KEM)](https://www.rfc-editor.org/rfc/rfc10042.html) · [RFC 9941 (SSH key exchange sntrup761x25519-sha512)](https://www.rfc-editor.org/rfc/rfc9941.html) · [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) · [NIST IR 8547 (transition to PQC standards)](https://csrc.nist.gov/pubs/ir/8547/final)
