# Mapa Brasil: LGPD, normas de segurança cibernética do CMN e do BCB, e ICP-Brasil

Ramo secundário da documentação: o projeto é internacional e a documentação
principal é em inglês. Aqui fica a relação entre os achados do Scoras PQC e as
normas brasileiras, para ajudar organizações no Brasil a priorizar. É
**orientação, não parecer jurídico**; confirme com a sua área jurídica e de
compliance.

## Situação atual

Nenhuma norma brasileira exige hoje, de forma geral, inventário criptográfico
ou migração para criptografia pós-quântica. Três atos oficiais já apontam nessa
direção:

- **Instrução Normativa ITI nº 35, de 30/01/2026**, que atualiza o
  DOC-ICP-01.01 para a versão 6.0 e passa a **permitir** ML-DSA e ML-KEM na
  ICP-Brasil (detalhes abaixo).
- **Portaria ITI nº 38/2026** (DOU de 26/06/2026), que cria um grupo de trabalho
  para inventariar aplicações e propor um plano de migração pós-quântica da
  ICP-Brasil.
- **Orientação de Segurança da Informação (OSIC) GSI nº 15/2024**, atualizada em
  28/02/2025, que recomenda a adoção faseada da criptografia pós-quântica e
  informa que a IN GSI nº 3/2013 está em revisão para tratar do tema.

## Por que isso importa no Brasil

- **LGPD (Lei 13.709/2018).** O art. 46 exige que os agentes de tratamento
  adotem medidas de segurança, técnicas e administrativas, aptas a proteger os
  dados pessoais, e o art. 6º, VII, define o princípio da segurança. O art. 48,
  § 1º, III, pede que a comunicação de incidente informe as medidas técnicas e
  de segurança usadas, e o § 3º manda considerar, no juízo de gravidade, se os
  dados foram tornados ininteligíveis para terceiros não autorizados. A
  Resolução CD/ANPD nº 15/2024 regula a comunicação de incidentes (prazo de 3
  dias úteis) e não trata de criptografia; o tema aparece só nas orientações da
  ANPD.
- **Resolução CMN 4.893/2021**, alterada pelas Resoluções CMN 5.117/2024 e
  **5.274, de 18/12/2025** (prazo de adequação até 01/03/2026). Trata da
  política de segurança cibernética das instituições autorizadas pelo Banco
  Central e da contratação de processamento, armazenamento de dados e
  computação em nuvem. Entre os procedimentos e controles mínimos, o art. 3º,
  § 2º, inclui expressamente **os mecanismos de criptografia** (inciso II) e **a
  gestão de certificados digitais** (inciso XII). O § 12 trata da guarda e do
  não compartilhamento de chaves privadas e da validação de revogação de
  certificados. O art. 3º-A, I, "f", veda o acesso de prestadores de serviço às
  chaves privadas de assinatura de mensagens na RSFN, e o art. 22-A exige teste
  de intrusão com periodicidade mínima anual, feito por terceiro independente.
- **Resolução BCB 85/2021.** Instituições de pagamento, sociedades corretoras e
  distribuidoras, corretoras de câmbio e prestadoras de serviços de ativos
  virtuais **não** seguem a CMN 4.893: seguem a BCB 85, cuja alteração pela
  **Resolução BCB 538, de 18/12/2025**, acompanha a da CMN 5.274.

## Mapa por categoria de achado

| Achado do Scoras PQC | LGPD | CMN 4.893 / BCB 85 (redações de 2025) |
|---|---|---|
| Criptografia vulnerável ao quântico (`rsa`, `ecdh-dh`, `ecdsa-eddsa-dsa`, `tls-no-hybrid-kex`) | Art. 46 e art. 6º, VII | Mecanismos de criptografia (CMN 4.893, art. 3º, § 2º, II) |
| Segredo ou chave fixa no código (`hardcoded-*`, `private-key-block`, `aws-access-key-id`, `secret-in-config`) | Art. 46 | Guarda e não compartilhamento de chaves privadas (art. 3º, § 12) |
| Verificação TLS desligada, versão TLS legada (`tls-verification-disabled`, `curl-insecure`, `tls-legacy-version`) | Art. 46 | Criptografia e gestão de certificados digitais (art. 3º, § 2º, II e XII) |
| Verificação da chave de host SSH desligada (`ssh-host-key-verification-disabled`) | Art. 46 | Mecanismos de criptografia (art. 3º, § 2º, II) |
| Certificado perto do vencimento (`tls-certificate-expiring`) | Art. 46 | Gestão de certificados digitais (art. 3º, § 2º, XII) |
| Algoritmo fraco ou cifra sem autenticação (`weak-cipher`, `ecb-mode`, `weak-hash`, `cbc-ctr-without-mac`) | Art. 46 | Mecanismos de criptografia (art. 3º, § 2º, II) |
| Aleatoriedade fraca (`weak-randomness`) | Art. 46 | Mecanismos de criptografia (art. 3º, § 2º, II) |

Os artigos da coluna da direita são os da CMN 4.893. Para as instituições
sujeitas à BCB 85, confira o dispositivo equivalente no texto da BCB 85 com a
redação da BCB 538.

## ICP-Brasil

A IN ITI nº 35/2026 (DOC-ICP-01.01, versão 6.0) passou a aceitar, além dos
algoritmos clássicos:

| Uso | Algoritmos aceitos |
|---|---|
| Certificado de usuário final | RSA 2048, brainpoolP256r1, Curve25519, Ed25519, Ed448, E-521 ou **ML-DSA-44** |
| Certificado de autoridade certificadora | RSA 4096, brainpoolP512r1, Ed448, E-521, **ML-DSA-65** ou **ML-DSA-87** |
| Acordo de chaves | Inclui **ML-KEM-512**, **ML-KEM-768** e **ML-KEM-1024** |

A instrução não aposenta RSA nem curvas elípticas e não fixa cronograma de
migração.

## O que a troca híbrida resolve e o que não resolve

A troca de chaves híbrida (`X25519MLKEM768`) protege o dado em trânsito contra o
risco de "coletar agora, decifrar depois". Ela não cobre dado em repouso,
backups e logs, que precisam de proteção própria, nem assinaturas digitais, cuja
migração para ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205) é um passo seguinte.

O Scoras PQC não substitui o teste de intrusão exigido pelo art. 22-A da CMN
4.893, nem auditorias ou avaliações de conformidade, que são feitos por
terceiros especializados.

## Fontes oficiais

- LGPD, texto compilado: <https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709compilado.htm>
- ANPD, comunicação de incidente de segurança: <https://www.gov.br/anpd/pt-br/assuntos/comunicacao-de-incidentes-de-seguranca-cis>
- Resolução CMN 4.893: <https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20CMN&numero=4893>
- Resolução CMN 5.274: <https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20CMN&numero=5274>
- Resolução BCB 85: <https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=85>
- Resolução BCB 538: <https://www.bcb.gov.br/estabilidadefinanceira/exibenormativo?tipo=Resolução%20BCB&numero=538>
- IN ITI nº 35/2026: <https://repositorio.iti.gov.br/instrucoes-normativas/IN2026_35_DOC_ICP_01.01_PQC.htm>

## Aviso

Este documento relaciona achados técnicos a normas para ajudar na priorização.
Não é aconselhamento jurídico e não garante conformidade. Normas mudam: consulte
sempre o texto oficial nos sites do Planalto, da ANPD, do Banco Central e do
ITI. A adequação formal depende da avaliação jurídica e de compliance da
organização.
