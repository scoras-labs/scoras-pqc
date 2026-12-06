# Scoras PQC (português)

> A documentação principal do projeto é em inglês (padrão internacional). Esta é
> a versão em português. Veja o [README em inglês](../../README.md).

**Prontidão pós-quântica para o seu código e seus endpoints TLS. Um binário Rust, sem dependências.**

O `scoras-pqc` encontra onde um código ainda depende de criptografia que um futuro
computador quântico, ou um ataque assistido por IA, poderia quebrar (RSA, curvas
elípticas, cifras fracas), e verifica se os endpoints TLS negociam a troca de
chaves híbrida pós-quântica `X25519MLKEM768`. Gera um relatório priorizado, saída
para CI, um arquivo SARIF (para o code scanning do GitHub) e um CBOM (inventário
criptográfico no padrão CycloneDX).

Ele não escreve nem altera criptografia. Faz inventário, testa e aconselha. É um
único binário Rust estático: sem Python, sem OpenSSL para instalar, igual em
qualquer distribuição Linux, macOS e Windows.

> Não é certificação, auditoria nem garantia. Para dados de alto valor, tenha a
> revisão de um criptógrafo.

Mantido pela Scoras Digital. Licença Apache-2.0, © Scoras Tecnologia Digital LTDA.

## Início rápido

```sh
cargo install --git https://github.com/scoras-labs/scoras-pqc
scoras-pqc scan --root . --format md,json,sarif,cbom --out report
scoras-pqc tls  --hosts hosts.csv --out report --rounds 2
scoras-pqc scan --root . --fail-on high
```

Formas de instalação (binários prontos, Homebrew, Scoop, Docker, Action do
GitHub) e uso dentro de agentes (Claude Code, Codex, Cursor, Gemini CLI) estão em
[docs/INSTALL.md](../INSTALL.md).

## Relação com o Scoras Quantum Safe

O Scoras PQC é o scanner open source, gratuito, para todos. O **Scoras Quantum
Safe** é a oferta comercial da Scoras Digital: inventário em escala,
implementação, revisão por criptógrafo e suporte.

## Brasil: LGPD e CMN 5.274

Veja [BRASIL-LGPD.md](BRASIL-LGPD.md) para o mapa dos achados nas normas
brasileiras. É orientação, não parecer jurídico.
