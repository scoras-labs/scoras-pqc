# Mapa Brasil: LGPD e Resolução CMN 4.893 (redação da 5.274)

Ramo secundário da documentação: o projeto é internacional e a documentação
principal é em inglês. Aqui fica a relação entre os achados do Scoras PQC e as
normas brasileiras, para ajudar organizações no Brasil a priorizar. É
**orientação, não parecer jurídico**; confirme com a sua área jurídica e de
compliance.

## Por que isso importa no Brasil

- **LGPD (Lei 13.709/2018).** O art. 46 exige que agentes de tratamento adotem
  medidas de segurança, técnicas e administrativas, aptas a proteger os dados
  pessoais, e o art. 6º, VII, define o princípio da segurança. Dado pessoal
  trafegado ou armazenado com criptografia inadequada é um risco direto.
- **Resolução CMN 4.893/2021, alterada pela Resolução CMN 5.274, de
  18/12/2025.** Trata da política de segurança cibernética das instituições
  autorizadas pelo Banco Central e da contratação de processamento,
  armazenamento de dados e computação em nuvem. Com a redação dada pela 5.274,
  os procedimentos e controles mínimos passaram a incluir expressamente os
  mecanismos de criptografia.

## Mapa por categoria de achado

| Achado do Scoras PQC | LGPD | Res. CMN 4.893 (redação da 5.274) |
|---|---|---|
| Criptografia vulnerável ao quântico (`rsa`, `ecdh-dh`, `tls-no-hybrid-kex`) | Art. 46 e art. 6º, VII | Mecanismos de criptografia nos controles mínimos |
| Segredo ou chave fixa no código (`hardcoded-*`, `private-key-block`, `aws-access-key-id`, `secret-in-config`) | Art. 46 | Controles de segurança cibernética e gestão de acessos |
| Verificação TLS desligada, versão TLS legada (`tls-verification-disabled`, `curl-insecure`, `tls-legacy-version`) | Art. 46 | Proteção de dados em trânsito |
| Algoritmo fraco ou cifra sem autenticação (`weak-cipher`, `ecb-mode`, `weak-hash`, `cbc-ctr-without-mac`) | Art. 46 | Mecanismos de criptografia nos controles mínimos |
| Aleatoriedade fraca (`weak-randomness`) | Art. 46 | Mecanismos de criptografia nos controles mínimos |

## O que a troca híbrida resolve e o que não resolve

A troca de chaves híbrida (`X25519MLKEM768`) protege o dado em trânsito contra o
risco de "coletar agora, decifrar depois". Ela não cobre dado em repouso,
backups e logs, que precisam de proteção própria, nem assinaturas digitais, cuja
migração para ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205) é um passo seguinte.

Testes de intrusão, auditorias e avaliações de conformidade exigidos por
regulação são independentes e feitos por terceiros especializados; o Scoras PQC
não os substitui.

## Aviso

Este documento relaciona achados técnicos a normas para ajudar na priorização.
Não é aconselhamento jurídico e não garante conformidade. Consulte sempre o
texto oficial das normas no site do Banco Central e do Planalto; a adequação
formal depende da avaliação jurídica e de compliance da organização.
