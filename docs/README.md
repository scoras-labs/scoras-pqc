# Scoras PQC documentation

| I want to... | Read |
|---|---|
| Install it on Linux, macOS or Windows | [INSTALL.md](INSTALL.md) |
| Learn every command, flag and output file | [USAGE.md](USAGE.md) |
| Understand a finding and how to fix it | [RULES.md](RULES.md) |
| See how each algorithm is classified, and why | [ALGORITHMS.md](ALGORITHMS.md) |
| Know how often the scanner is right, and where it is wrong | [ACCURACY.md](ACCURACY.md) |
| Evaluate findings against a policy profile (`--policy`) | [POLICY.md](POLICY.md) |
| See how the rules map to NIST standards and dates | [NIST.md](NIST.md) |
| Map findings to a CycloneDX cryptography bill of materials | [CBOM.md](CBOM.md) |
| Use it from Claude Code, Codex, Gemini CLI, Cursor, Qwen Code or another agent | [AI-AGENTS.md](AI-AGENTS.md) |
| Run it in CI | [USAGE.md › Continuous integration](USAGE.md#continuous-integration), [examples/ci/](../examples/ci/) |
| Understand how it works inside | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Know the principles and what is out of scope | [DESIGN.md](DESIGN.md) |
| See what is planned | [ROADMAP.md](ROADMAP.md) |
| Get quick answers | [FAQ.md](FAQ.md) |
| Contribute | [CONTRIBUTING.md](../CONTRIBUTING.md), [BUILD_PLAN.md](BUILD_PLAN.md) |
| Report a vulnerability | [SECURITY.md](../SECURITY.md) |
| Ler em português | [pt-BR/README.pt-BR.md](pt-BR/README.pt-BR.md), [pt-BR/REGRAS.md](pt-BR/REGRAS.md), [pt-BR/ALGORITMOS.md](pt-BR/ALGORITMOS.md), [pt-BR/POLITICAS.md](pt-BR/POLITICAS.md), [pt-BR/BRASIL-LGPD.md](pt-BR/BRASIL-LGPD.md) |

## Map

```mermaid
flowchart LR
    R[README] --> I[INSTALL]
    R --> U[USAGE]
    U --> RU[RULES]
    RU --> AL[ALGORITHMS]
    U --> CI["examples/ci"]
    RU --> N[NIST]
    R --> AG[AI-AGENTS]
    AG --> INT["integrations/"]
    R --> A[ARCHITECTURE]
    A --> D[DESIGN]
    D --> RM[ROADMAP]
    R --> F[FAQ]
    R --> PT[pt-BR]
```

`RULES.md` and `pt-BR/REGRAS.md` are generated from `src/catalog.rs`, and
`ALGORITHMS.md` and `pt-BR/ALGORITMOS.md` from `catalog/algorithms.toml`, and
`POLICY.md` and `pt-BR/POLITICAS.md` from `catalog/policy.toml`, and
`ACCURACY.md` from the labelled corpus in `corpus/`; a test fails if they
drift. Every relative link in these documents is checked by
`tests/docs_links.rs`.
