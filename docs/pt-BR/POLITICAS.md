# Perfis de política

<!-- Gerado a partir de `catalog/policy.toml` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar a política, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

`scan` e `cert` aceitam `--policy PERFIL[,PERFIL]` (e `--policy-date AAAA-MM-DD`, para avaliar em outro dia). Cada achado que cita um algoritmo para o qual o perfil tem datas recebe `policy: [{ profile, status, date, source }]`, e o relatório recebe um resumo por perfil. `status` é `allowed`, `deprecated` ou `disallowed` no dia avaliado; `date` é a data que o decide. Os relatórios dizem "não atende ao perfil X em DATA, segundo FONTE". Um resultado indica o que um documento oficial fixa para um algoritmo; não é certificação, declaração de conformidade nem auditoria. Achados cujo algoritmo o perfil não tem regra para são contados como não avaliados. Toda data vem de um documento oficial, lido no dia indicado; onde nenhum publica data, o perfil não tem.

## `cnsa-2.0`

NSA CNSA 2.0, Commercial National Security Algorithm Suite 2.0

Cobre os algoritmos e conjuntos de parâmetros que estão fora da suíte. Não são avaliados: os algoritmos da suíte (AES-256, ML-KEM-1024, ML-DSA-87, SHA-384, SHA-512), que não têm data final; SHA3-384 e SHA3-512, permitidos só em funções internas de hardware, o que um achado não mostra; troca de chaves híbrida, que a FAQ decide por protocolo; FN-DSA e HQC, cujos padrões não são finais; um achado que não diz o conjunto de parâmetros; e um hash com uso que não é de segurança.

Fontes

| Documento | Consultado em |
|---|---|
| [NSA, Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions (October 2026, Ver. 2.2), CNSA 2.0 table and Timeframe](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) | 2026-12-31 |
| [NSA, Announcing the Commercial National Security Algorithm Suite 2.0 (September 2022, Ver. 1.0), Tables I to III](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF) | 2026-12-31 |

| Algoritmos | Depreciado a partir de | Proibido a partir de | Fonte |
|---|---|---|---|
| RSA, ECDH, X25519, X448, DH, ECDSA, EdDSA, DSA, SLH-DSA, AES-128, AES-192, ChaCha20-Poly1305, 3DES, DES, RC4, RC2, Blowfish, MD4, MD5, SHA-1, SHA-256, SHA3-256 | 2027-01-01 | 2031-12-31 | NSA CNSA 2.0 FAQ |
| ML-KEM-512, ML-KEM-768, ML-DSA-44, ML-DSA-65 | 2027-01-01 | 2031-12-31 | NSA CNSA 2.0 FAQ |

Como a fonte foi lida: Depreciado a partir da data em que o CNSA 2.0 passa a ser exigido em novas aquisições; proibido a partir da data em que os algoritmos do CNSA 2.0 passam a ser obrigatórios, "unless otherwise noted". A correspondência com esses dois estados é do Scoras PQC, não do documento. Antes da primeira data, `allowed` significa só que o CNSA 2.0 não fixa data anterior: outras regras podem já proibir o algoritmo.

Como a fonte foi lida: A suíte tem só ML-KEM-1024 e ML-DSA-87, então os conjuntos de parâmetros menores têm as datas dos algoritmos de fora dela. Um achado que não diz o conjunto de parâmetros não é avaliado.

## `nist-ir-8547`

NIST IR 8547, transition to post-quantum cryptography standards

Cobre os algoritmos de chave pública vulneráveis ao quântico das Tabelas 2 e 4. Algoritmos simétricos e funções de hash não são avaliados.

Fontes

| Documento | Consultado em |
|---|---|
| [NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, October 2026), Tables 2 and 4](https://csrc.nist.gov/pubs/ir/8547/final) | 2026-12-09 |

| Algoritmos | Depreciado a partir de | Proibido a partir de | Fonte |
|---|---|---|---|
| RSA, ECDH, X25519, X448, DH, ECDSA, EdDSA | 2031-01-01 | 2036-01-01 | NIST IR 8547 |

Como a fonte foi lida: "Deprecated after 2030" é lido como a partir de 2031-01-01 e "disallowed after 2035" como a partir de 2036-01-01.

