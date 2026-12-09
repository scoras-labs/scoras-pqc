<div align="center">

<h1>
  <a href="https://scoras.com.br">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/readme-banner-dark-pt.png">
      <img src="../../assets/brand/readme-banner-light-pt.png" alt="Scoras PQC, da Scoras Digital: inventário criptográfico e prontidão pós-quântica para código, configuração e endpoints TLS" width="100%">
    </picture>
  </a>
</h1>

**Inventário criptográfico e prontidão pós-quântica** para código-fonte,
arquivos de configuração e endpoints TLS em produção.<br>
Um único binário Rust, sem Python nem OpenSSL para instalar; estático no Linux (musl).<br>
Só leitura: o `scan` e o `cert` funcionam offline, e o `tls` e o `ssh` se conectam apenas aos hosts informados.<br>
Alinhado ao NIST FIPS 203, 204, 205 e IR 8547.

[English](../../README.md) ·
[Instalação](../INSTALL.md) ·
[Uso](../USAGE.md) ·
[Regras](REGRAS.md) ·
[Algoritmos](ALGORITMOS.md) ·
[Perfis de política](POLITICAS.md) ·
[NIST](../NIST.md) ·
[Agentes de IA](../AI-AGENTS.md) ·
[LGPD, CMN e ICP-Brasil](BRASIL-LGPD.md)

</div>

---

> A documentação principal é em inglês. Esta página resume o projeto em
> português; as regras estão traduzidas em [REGRAS.md](REGRAS.md), e os
> relatórios saem em português com `--lang pt` (ou com o sistema em `pt_BR`).

> **Situação:** este é um projeto novo, na versão 0.x. As flags da linha de
> comando podem mudar entre versões menores, e o projeto ainda não passou por
> revisão independente de um criptógrafo.

Um computador quântico criptograficamente relevante vai quebrar RSA,
criptografia de curvas elípticas e Diffie-Hellman. O tráfego gravado hoje pode
ser decifrado depois ("coletar agora, decifrar depois"). Por isso o NIST IR 8547
deprecia esses algoritmos depois de 2030 e os proíbe depois de 2035, e por isso
o ML-KEM (FIPS 203) e a troca híbrida `X25519MLKEM768` já estão em navegadores,
CDNs e bibliotecas TLS.

**O Scoras PQC mostra onde você está.** Num repositório, ele encontra:

- criptografia de chave pública vulnerável ao quântico: RSA, curvas elípticas e
  Diffie-Hellman, no código e na configuração de servidores;
- cifras, modos e hashes fracos ou legados: DES e 3DES, RC4, ECB, MD5, SHA-1, e
  cifragem CBC ou CTR sem MAC;
- segredos, chaves privadas, chaves de acesso a nuvem, chaves e nonces fixos no
  código;
- certificados e chaves guardados em arquivos ou escritos no código e na
  configuração (PEM, DER, JSON Web Keys, OpenSSH), com o algoritmo real, o
  tamanho da chave ou a curva, o titular, o emissor e a validade do
  certificado, e quando ele vale além dos prazos do NIST;
- TLS inseguro: verificação de certificado desligada, versões antigas do
  protocolo e configuração que impede a troca de chaves híbrida;
- aleatoriedade fraca e alegações de criptografia pós-quântica sem
  implementação real por trás;
- a criptografia pós-quântica que você já usa, para que o avanço também
  apareça.

Em endpoints TLS em produção, ele oferece o `X25519MLKEM768`, a troca de chaves
híbrida que os navegadores atuais oferecem, e informa o que o servidor negocia,
junto com a chave, o algoritmo de assinatura e a validade do certificado. Cada
achado vem com prioridade de migração, recomendação e a referência do NIST.

É um scanner, não uma biblioteca criptográfica: não implementa, não altera e não
"conserta" criptografia.

## Garantias

| | |
|---|---|
| **Só leitura** | O `scan` e o `cert` nunca alteram, movem ou apagam os arquivos que leem. |
| **Offline** | O `scan` e o `cert` nunca abrem conexão de rede. O CI comprova isso a cada mudança: um trace de chamadas de sistema não mostra nenhum socket de rede, e uma execução num namespace de rede sem interfaces dá os mesmos achados. |
| **Só handshake** | O `tls` conecta apenas aos hosts informados, completa o handshake e não envia dados de aplicação. O `ssh` conecta apenas aos hosts informados, envia a linha de identificação, lê os algoritmos que o servidor oferece e fecha a conexão: sem troca de chaves e sem autenticação. |
| **Sem telemetria** | Nenhum comando relata uso, procura atualizações ou contata qualquer servidor além dos alvos que você passar ao `tls` e ao `ssh`. |
| **Segredos ocultados** | Os relatórios mostram arquivo e linha de um segredo, não o valor. O valor que uma regra reconhece é sempre removido, e também outros valores entre aspas com aparência de senha ou de chave gerada. Um segredo sem essa aparência ainda pode aparecer na linha de outro achado; por isso, trate os relatórios como sensíveis. |
| **Nenhuma criptografia escrita** | Usa bibliotecas auditadas: rustls com o provedor aws-lc-rs. |
| **Um binário** | Sem Python, sem OpenSSL, sem runtime para instalar. O build estático `musl` roda em qualquer distribuição Linux. |
| **Saída honesta** | Todo relatório diz que a detecção é por padrões, tem falsos positivos e não é certificação nem auditoria. |

## Início rápido

```sh
# Instalar a partir do código-fonte (Rust 1.88+ e um compilador C; binários prontos em docs/INSTALL.md)
cargo install --locked --git https://github.com/scoras-labs/scoras-pqc

# Inventário de um repositório (só leitura, offline), relatório em português
scoras-pqc scan --root . --out relatorio --lang pt

# Testar a troca de chaves híbrida X25519MLKEM768 em endpoints TLS (só handshake)
scoras-pqc tls example.com api.example.com:8443 --out relatorio --lang pt

# Ler os algoritmos de troca de chaves que servidores SSH oferecem (sem troca de chaves nem autenticação)
scoras-pqc ssh bastion.example.com --out relatorio --lang pt

# Descrever arquivos de certificado e de chave: algoritmo, tamanho, assinatura, emissor, validade
scoras-pqc cert server.crt jwks.json --lang pt

# Reunir o JSON de execuções anteriores de scan, tls e cert num só CBOM (só leitura, offline)
scoras-pqc report --in resultados --out relatorio --lang pt

# Barrar um pipeline de CI: código de saída 1 se houver achado de prioridade alta
scoras-pqc scan --root . --fail-on high

# Em base de código existente: aceitar os achados de hoje e barrar só os novos
scoras-pqc scan --root . --write-baseline pqc-baseline.json
scoras-pqc scan --root . --baseline pqc-baseline.json --fail-on high
```

## Como funciona

```mermaid
flowchart LR
    subgraph SCAN["scoras-pqc scan (só leitura, offline)"]
        direction TB
        A[Repositório] --> B[Percorre e classifica<br/>pula vendor, binários, arquivos grandes]
        B --> C[Regras por linha<br/>19 detectores]
        B --> D[Regras por arquivo<br/>PQC falso, CBC/CTR sem MAC]
        C --> S[Árvore sintática<br/>Python, JavaScript, TypeScript, Go]
        C -->|outros arquivos| E[Oculta segredos<br/>rebaixa caminhos de teste]
        S --> E
        D --> E
        E --> F[.pqcignore]
    end
    subgraph TLS["scoras-pqc tls (só handshake)"]
        direction TB
        G[Hosts ou CSV] --> H[ClientHello oferece<br/>X25519MLKEM768 primeiro]
        H --> I[Grupo negociado, versão TLS,<br/>chave e validade do certificado]
        I --> J[Híbrido só se todas<br/>as rodadas negociaram]
    end
    F --> K[Achados<br/>severidade = prioridade de migração]
    J --> K
    K --> L[report.md · findings.json · findings.csv<br/>tls-report.md · tls.json · readiness.svg]
    K --> M{"--fail-on"}
    M -->|achado no nível ou acima| N[saída 1]
    M -->|caso contrário| O[saída 0]
```

Os fluxogramas completos estão em [ARCHITECTURE.md](../ARCHITECTURE.md).

## O que ele detecta

| Categoria | Regras | Severidade máxima |
|---|---|---|
| Criptografia vulnerável ao quântico | `rsa`, `ecdh-dh`, `ecdsa-eddsa-dsa`, `classical-certificate`, `classical-public-key`, `tls-no-hybrid-kex` | Alta |
| Segredos (sempre ocultados) | `private-key-block`, `aws-access-key-id`, `secret-in-config`, `hardcoded-secret` | Alta |
| Chaves e nonces fixos | `hardcoded-key-or-nonce`, `hardcoded-key-bytes` | Alta |
| Algoritmos fracos ou legados | `weak-cipher`, `ecb-mode`, `weak-hash` | Alta |
| Configuração de TLS e SSH | `tls-verification-disabled`, `curl-insecure`, `ssh-host-key-verification-disabled`, `tls-legacy-version`, `pqc-blocked-by-config` | Alta |
| Cifra sem autenticação | `cbc-ctr-without-mac` | Média |
| Alegação pós-quântica não verificada | `fake-pqc` | Média |
| Aleatoriedade fraca | `weak-randomness` | Média |
| Operação dos endpoints TLS | `tls-certificate-expiring`, `tls-unreachable` | Média |
| Sinais pós-quânticos | `pqc-adoption`, `tls-hybrid-kex` | Info |

Severidade é **prioridade de migração**, não explorabilidade: em cada nível, a
troca de chaves exposta a "coletar agora, decifrar depois" vem primeiro.
Segredos em caminhos de teste saem com severidade baixa. Todas as regras, com
CWE, recomendação, referências do NIST e fixtures, estão em
[REGRAS.md](REGRAS.md).

## Alinhamento com o NIST

| Norma | Situação | Uso no Scoras PQC |
|---|---|---|
| FIPS 203 (ML-KEM) | Final (2024) | Alvo para troca de chaves; ML-KEM-768 como padrão. |
| FIPS 204 (ML-DSA) | Final (2024) | Alvo para assinaturas; reconhecido em certificados pelo `tls`. |
| FIPS 205 (SLH-DSA) | Final (2024) | Alternativa de assinatura baseada em hash; reconhecida pelo `tls`. |
| IR 8547 (transição) | Final (2026) | Depreciado depois de 2030, proibido depois de 2035: as datas de todo achado vulnerável ao quântico. |
| SP 800-227 (KEMs) | Final (2025) | Orientação para troca de chaves híbrida, citada nas recomendações. |

Detalhes, datas e o mapa regra a regra: [NIST.md](../NIST.md) (em inglês).

## Saídas

| Comando | Arquivo | Uso |
|---|---|---|
| `scan` | `report.md` | Relatório para pessoas (inglês ou português) |
| `scan` | `findings.json` | Automação (`schema_version` 1, [esquema](../../schemas/findings.schema.json)) |
| `scan` | `findings.csv` | Planilhas |
| `scan` | `findings.sarif` | Code scanning (SARIF 2.1.0, `--format sarif`) |
| `scan` | `cbom.cdx.json` | Inventário criptográfico CycloneDX 1.6 ou 1.7 (`--format cbom`, [mapeamento](../CBOM.md)) |
| `tls` | `tls-report.md`, `tls.json`, `tls-measurements.csv` | Relatório, automação ([esquema](../../schemas/tls.schema.json)), planilhas |
| `tls` | `readiness.svg` | Gráfico de prontidão por categoria |
| `ssh` | `ssh-report.md`, `ssh.json`, `ssh-endpoints.csv` | Relatório, automação ([esquema](../../schemas/ssh.schema.json)), planilhas |
| `ssh` | `ssh.cdx.json` | Inventário criptográfico CycloneDX (`--format cbom`) |

## Uso com agentes de IA

O Scoras PQC funciona com qualquer agente de código, porque é uma CLI com saída
JSON estável. O repositório traz uma [skill para o Claude Code](../../integrations/claude-code/skills/scoras-pqc/SKILL.md),
uma [regra para o Cursor](../../integrations/cursor/scoras-pqc.mdc) e um
[trecho para `AGENTS.md`](../../integrations/AGENTS-snippet.md) que serve para
Codex, Gemini CLI, Antigravity, Qwen Code, GitHub Copilot, Kimi Code, Devin,
OpenCode e outros. Modelos como DeepSeek, Qwen e Kimi rodam dentro desses
harnesses com as mesmas instruções. Guia completo:
[AI-AGENTS.md](../AI-AGENTS.md).

## Ignorar achados

Crie um `.pqcignore` (ou `.scoras-pqcignore`) na raiz do scan:

```gitignore
# Diretórios e globs não são lidos
vendor/
*.min.js

# Remover uma regra em todo lugar, ou só em um caminho
rule:weak-hash
rule:weak-randomness tests/**

# Remover os achados de uma linha
src/cache.py:42
```

Arquivos e achados suprimidos sempre aparecem contados no relatório. Uma linha
também pode ser suprimida no próprio código, com motivo obrigatório e validade
opcional: `# scoras-pqc: ignore[weak-hash] reason="..." until=2027-06-30`. Dentro de
um repositório Git, os arquivos que o `.gitignore` exclui não são lidos; o
`--no-gitignore` lê esses também.

## Códigos de saída

| Código | Significado |
|---|---|
| `0` | Sucesso |
| `1` | Há achado no nível de `--fail-on` ou acima (no `scan`, em código de produção, a não ser com `--fail-on-all-contexts`) |
| `2` | Falha de execução: entrada ilegível ou inválida, saída que não pôde ser gravada, ou nenhum endpoint TLS alcançado. Tem prioridade sobre o `1` |
| `3` | Argumento inválido: flag ou valor desconhecido, alvo inválido, `svg` com `scan`, `tls` sem alvo |

## Limitações

- A detecção é por padrões. Em Python, JavaScript, TypeScript e Go, as
  chamadas às principais bibliotecas de criptografia também são resolvidas
  pela árvore sintática, e nomes em comentários e em texto (frases, expressões regulares) são ignorados; nas outras linguagens e em arquivos de configuração, nomes em comentários são ignorados; chaves e certificados são lidos pelo formato. Encontra o que está escrito, não o que executa, e
  tem falsos positivos.
- No conjunto `holdout` do corpus rotulado, o `scan` tem 94% de precisão e 83%
  de recall. A amostra é pequena: 6 projetos sintéticos com 64 arquivos,
  escritos e rotulados pelos mantenedores, e por isso o resultado em outro
  código pode ser diferente. A `weak-hash` é a regra com mais falsos positivos
  ali (55% de precisão). O [ACCURACY.md](../ACCURACY.md) (em inglês) traz os
  números por regra e por linguagem, e cada linha em que o scanner erra.
- O `scan` lê código-fonte, configuração, chaves e certificados; não analisa binários, imagens de
  container nem pacotes móveis.
- O `tls` mostra o que o endpoint negocia com esta sonda. Ela não reproduz o
  ClientHello completo de um navegador (as extensões e as cifras são outras), e
  por isso um servidor pode responder de outra forma a um navegador real. O
  servidor também pode aceitar mais do que negocia, e o resultado pode variar
  entre os servidores atrás de um mesmo nome.
- Não é certificação, auditoria nem atestado de conformidade. Para dados de
  alto valor, tenha a revisão de um criptógrafo.

## Brasil: LGPD, CMN, BCB e ICP-Brasil

O mapa dos achados para a LGPD, para a Resolução CMN 4.893 e a Resolução BCB 85
(com as redações de 2025) e o que a ICP-Brasil já aceita de criptografia
pós-quântica estão em [BRASIL-LGPD.md](BRASIL-LGPD.md). É orientação, não
parecer jurídico.

## Contribuir

Contribuições são bem-vindas: regras novas (com fixtures positiva e negativa),
correções de falso positivo, traduções e documentação. Veja
[CONTRIBUTING.md](../../CONTRIBUTING.md) e o
[Código de Conduta](../../CODE_OF_CONDUCT.md). Vulnerabilidades no próprio
Scoras PQC: [SECURITY.md](../../SECURITY.md).

O Scoras PQC é desenvolvido com a ajuda de agentes de IA para programação. A
pessoa que assina uma mudança (sign-off) é a autora dela e responde por ela.

## Licença e marca

Licença [Apache 2.0](../../LICENSE). Copyright © 2026 Scoras Tecnologia Digital
LTDA. "Scoras" é marca da Scoras Tecnologia Digital LTDA; a licença não permite
usar o nome nem os logotipos da Scoras no nome ou na identidade visual de obras
derivadas ([termos de uso da marca](../../assets/brand/README.md)).

---

<div align="center">
  <a href="https://scoras.com.br">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/scoras-digital-logo-dark.png">
      <img src="../../assets/brand/scoras-digital-logo-light.png" alt="Scoras Digital" width="80">
    </picture>
  </a>
  <br>
  <sub>Desenvolvido e mantido pela <b>Scoras Digital</b>.</sub>
</div>
