# Mapa Brasil: LGPD e Resolução CMN 5.274

Ramo secundário da documentação (o projeto é internacional e em inglês). Aqui fica
o mapa dos achados do Scoras PQC para as normas brasileiras, útil para empresas no
Brasil. É **orientação, não parecer jurídico**; confirme com a área jurídica.

## Por que isso importa no Brasil

- **LGPD (Lei 13.709/2018):** exige segurança adequada para dados pessoais. Dado
  pessoal armazenado ou trafegado sem criptografia adequada é risco direto.
- **Resolução CMN 5.274 (dez/2025):** incluiu mecanismos de criptografia nos
  controles mínimos das instituições financeiras, passou a exigir teste de
  intrusão anual e vedou o acesso de prestadores às chaves privadas do Pix e do
  STR.

## Mapa por categoria de achado

| Achado do Scoras PQC | LGPD | CMN 5.274 |
|---|---|---|
| Segredo/chave fixa no código | Art. 46 (segurança) e Art. 6, VII (segurança) | Controle de criptografia e gestão de chaves |
| Dado pessoal sem criptografia (em repouso/trânsito) | Art. 46 | Mecanismos de criptografia nos controles mínimos |
| TLS com verificação desligada / troca de chaves clássica | Art. 46 | Proteção de dados em trânsito |
| Prestador com acesso a chave privada | Art. 46, Art. 39 (operador) | Vedação explícita para Pix e STR |
| Cifra sem autenticação / algoritmo fraco | Art. 46 | Criptografia adequada nos controles mínimos |

## O que a troca híbrida resolve e o que não resolve

A troca de chaves híbrida (`X25519MLKEM768`) protege o dado em trânsito contra o
risco de "coletar agora, decifrar depois". Ela não cobre dado em repouso, backups
e logs, que precisam de camada própria (ver o Scoras Quantum Safe). O teste de
intrusão anual exigido pela 5.274 é independente e feito por terceiro
especializado; o Scoras PQC não o substitui.

## Aviso

Este documento relaciona achados técnicos a normas para ajudar na priorização.
Não é aconselhamento jurídico nem garante conformidade. A adequação formal depende
de avaliação da área jurídica e de compliance da organização.
