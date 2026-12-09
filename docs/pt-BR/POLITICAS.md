# Perfis de política

<!-- Gerado a partir de `catalog/policy.toml` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar a política, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`. -->

`scan` e `cert` aceitam `--policy PERFIL[,PERFIL]` (e `--policy-date AAAA-MM-DD`, para avaliar em outro dia). Cada achado que cita um algoritmo para o qual o perfil tem datas recebe `policy: [{ profile, status, date, source }]`, e o relatório recebe um resumo por perfil. `status` é `allowed`, `deprecated` ou `disallowed` no dia avaliado; `date` é a data que o decide. Os relatórios dizem "não atende ao perfil X em DATA, segundo FONTE". Um resultado indica o que um documento oficial fixa para um algoritmo; não é certificação, declaração de conformidade nem auditoria. Achados cujo algoritmo o perfil não tem regra para são contados como não avaliados. Toda data vem de um documento oficial, lido no dia indicado; onde nenhum publica data, o perfil não tem.

## `br-gov`

Brazilian government: ICP-Brasil (DOC-ICP-01.01) and the mapping in docs/pt-BR/BRASIL-LGPD.md

Sem datas por enquanto: a IN ITI 35/2026 acrescenta ML-DSA e ML-KEM à ICP-Brasil e não fixa data de depreciação ou proibição para nenhum algoritmo, e nenhum outro documento oficial brasileiro consultado fixa. Todo achado é relatado como não avaliado até que uma fonte oficial traga datas.

Fontes

| Documento | Consultado em |
|---|---|
| [Instrução Normativa ITI nº 35, de 30 de janeiro de 2026 (DOC-ICP-01.01, versão 6.0)](https://repositorio.iti.gov.br/instrucoes-normativas/IN2026_35_DOC_ICP_01.01_PQC.htm) | 2026-12-09 |

Nenhuma data está definida para este perfil; todo achado é relatado como não avaliado.

## `cnsa-2.0`

NSA CNSA 2.0, Commercial National Security Algorithm Suite 2.0

Cobre os algoritmos de chave pública vulneráveis ao quântico, nenhum dos quais está nas tabelas de algoritmos do CNSA 2.0. AES-128, SHA-256 e os demais algoritmos fora da suíte não são avaliados, porque os documentos consultados não dão datas para eles.

Fontes

| Documento | Consultado em |
|---|---|
| [NSA, Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions (October 2026, Ver. 2.2), Timeframe](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) | 2026-12-09 |
| [NSA, Announcing the Commercial National Security Algorithm Suite 2.0 (September 2022, Ver. 1.0), Tables I to III](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF) | 2026-12-09 |

| Algoritmos | Depreciado a partir de | Proibido a partir de | Fonte |
|---|---|---|---|
| RSA, ECDH, X25519, X448, DH, ECDSA, EdDSA | 2027-01-01 | 2031-12-31 | NSA CNSA 2.0 FAQ |

Como a fonte foi lida: Deprecado a partir da data em que o CNSA 2.0 passa a ser exigido em novas aquisições; proibido a partir da data em que os algoritmos do CNSA 2.0 passam a ser obrigatórios, "unless otherwise noted". A correspondência com esses dois estados é do Scoras PQC, não do documento.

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

