// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The rule reference (`docs/RULES.md`, `docs/pt-BR/REGRAS.md`) is generated
//! from `src/catalog.rs`, and the algorithm reference (`docs/ALGORITHMS.md`,
//! `docs/pt-BR/ALGORITMOS.md`) from `catalog/algorithms.toml`, so
//! documentation and behaviour cannot drift apart. After changing either
//! catalog, regenerate with:
//!
//! ```sh
//! SCORAS_PQC_BLESS=1 cargo test --test docs_sync
//! ```

use std::fmt::Write as _;
use std::path::Path;

use scoras_pqc::algorithms::{Algorithm, catalog, normalize};
use scoras_pqc::catalog::{RULES, RuleMeta, category_text};
use scoras_pqc::i18n::{Lang, messages};
use scoras_pqc::model::{Category, Primitive};
use scoras_pqc::output::md::rule_facts;

const LIVE_RULES: &[&str] = &[
    "tls-no-hybrid-kex",
    "tls-hybrid-kex",
    "tls-certificate-expiring",
    "tls-unreachable",
    "ssh-no-hybrid-kex",
    "ssh-hybrid-kex",
    "ssh-unreachable",
];

struct Words {
    title: &'static str,
    generated: &'static str,
    intro: &'static str,
    index: &'static str,
    command: &'static str,
    cwe: &'static str,
    fixtures: &'static str,
    none: &'static str,
    by_category: &'static str,
}

const EN: Words = Words {
    title: "Detection rules",
    generated: "Generated from `src/catalog.rs` by `tests/docs_sync.rs`; do not edit by hand. After changing the catalog run `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.",
    intro: "Severity is migration priority, not exploitability. Within each level, key establishment exposed to harvest-now-decrypt-later is listed first. Confidence reflects the detection method (high: measured handshake, call resolved from a syntax tree, or key or certificate parsed from its file; medium: specific pattern; low: heuristic) and never changes the severity that `--fail-on` uses. The family groups rules as `domain.topic`. Quantum and classical status are given when they hold for everything the rule matches; the deadline is the published transition date. A finding whose matched text names an algorithm in the [algorithm catalog](ALGORITHMS.md) carries that algorithm's classification instead. Detection is pattern-based and reports false positives; findings can be suppressed with a `.pqcignore` file (see [USAGE.md](USAGE.md#ignoring-findings-pqcignore)). Secrets and fixed keys found in test paths (`tests/`, `test_*`, `*.spec.*` and similar) keep their rule id but are reported in the category `secret-in-test` with low severity.",
    index: "Index",
    command: "Command",
    cwe: "CWE",
    fixtures: "Fixtures",
    none: "none",
    by_category: "Rules by category",
};

const PT: Words = Words {
    title: "Regras de detecção",
    generated: "Gerado a partir de `src/catalog.rs` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar o catálogo, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.",
    intro: "Severidade indica prioridade de migração, não explorabilidade. Em cada nível, o estabelecimento de chaves exposto a coletar-agora-decifrar-depois aparece primeiro. A confiança reflete o método de detecção (alta: handshake medido, chamada resolvida pela árvore sintática, ou chave ou certificado lido do próprio arquivo; média: padrão específico; baixa: heurística) e nunca muda a severidade usada pelo `--fail-on`. A família agrupa as regras como `domínio.tema`. As situações quântica e clássica aparecem quando valem para tudo o que a regra encontra; o prazo é a data de transição publicada. Um achado cujo trecho encontrado cita um algoritmo do [catálogo de algoritmos](ALGORITMOS.md) recebe a classificação desse algoritmo. A detecção é por padrões de texto e tem falsos positivos; achados podem ser suprimidos com um arquivo `.pqcignore` (veja [USAGE.md](../USAGE.md#ignoring-findings-pqcignore)). Segredos e chaves fixas em caminhos de teste (`tests/`, `test_*`, `*.spec.*` e semelhantes) mantêm o id da regra, mas aparecem na categoria `secret-in-test` com severidade baixa.",
    index: "Índice",
    command: "Comando",
    cwe: "CWE",
    fixtures: "Fixtures",
    none: "nenhum",
    by_category: "Regras por categoria",
};

/// The command that produces a rule's findings.
fn command_of(id: &str) -> &'static str {
    if id.starts_with("ssh-") {
        "ssh"
    } else if LIVE_RULES.contains(&id) {
        "tls"
    } else {
        "scan"
    }
}

fn anchor(id: &str) -> String {
    id.to_string()
}

fn cwe_link(r: &RuleMeta, none: &str) -> String {
    match r.cwe {
        Some(c) => format!(
            "[{c}](https://cwe.mitre.org/data/definitions/{}.html)",
            c.trim_start_matches("CWE-")
        ),
        None => none.to_string(),
    }
}

fn render(lang: Lang, w: &Words, fixtures_prefix: &str) -> String {
    let m = messages(lang);
    let mut s = String::new();
    let statics = RULES.iter().filter(|r| !LIVE_RULES.contains(&r.id)).count();
    let ssh = LIVE_RULES
        .iter()
        .filter(|id| id.starts_with("ssh-"))
        .count();
    let tls = LIVE_RULES.len() - ssh;
    let _ = writeln!(s, "# {}\n", w.title);
    let _ = writeln!(s, "<!-- {} -->\n", w.generated);
    let _ = writeln!(
        s,
        "{}\n",
        match lang {
            Lang::En => format!(
                "Scoras PQC ships **{} rules**: {statics} for `scan` (static, offline), {tls} for `tls` and {ssh} for `ssh` (live probes).",
                RULES.len()
            ),
            Lang::Pt => format!(
                "O Scoras PQC traz **{} regras**: {statics} para `scan` (estática, offline), {tls} para `tls` e {ssh} para `ssh` (sondas ao vivo).",
                RULES.len()
            ),
        }
    );
    let _ = writeln!(s, "{}\n", w.intro);

    let _ = writeln!(s, "## {}\n", w.index);
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} |\n|---|---|---|---|---|",
        m.rule, m.category, m.severity, w.cwe, w.command
    );
    for c in Category::ALL {
        for r in RULES.iter().filter(|r| r.category == c) {
            let cmd = command_of(r.id);
            let _ = writeln!(
                s,
                "| [`{}`](#{}) | {} | {} | {} | `{cmd}` |",
                r.id,
                anchor(r.id),
                category_text(c).0.get(lang),
                m.severity_label(r.severity),
                cwe_link(r, w.none)
            );
        }
    }

    let _ = writeln!(s, "\n## {}", w.by_category);
    for c in Category::ALL {
        let rules: Vec<&RuleMeta> = RULES.iter().filter(|r| r.category == c).collect();
        if rules.is_empty() {
            continue;
        }
        let (title, desc) = category_text(c);
        let _ = writeln!(s, "\n### {}\n", title.get(lang));
        let _ = writeln!(s, "{}\n", desc.get(lang));
        for r in rules {
            let _ = writeln!(s, "#### `{}`\n", r.id);
            let _ = writeln!(s, "**{}**\n", r.title.get(lang));
            let cmd = command_of(r.id);
            let _ = writeln!(
                s,
                "- {}: {} · {}: {} · {}: `{cmd}`",
                m.severity,
                m.severity_label(r.severity),
                w.cwe,
                cwe_link(r, w.none),
                w.command
            );
            let _ = writeln!(
                s,
                "- {}",
                rule_facts(r, m, lang)
                    .iter()
                    .map(|f| f.replace("**", ""))
                    .collect::<Vec<_>>()
                    .join(" · ")
            );
            if !LIVE_RULES.contains(&r.id) {
                let _ = writeln!(
                    s,
                    "- {}: [`tests/fixtures/rules/{id}/`]({fixtures_prefix}tests/fixtures/rules/{id}/)",
                    w.fixtures,
                    id = r.id
                );
            }
            let _ = writeln!(s, "- {}: {}", m.remediation, r.remediation.get(lang));
            if !r.references.is_empty() {
                let refs: Vec<String> = r
                    .references
                    .iter()
                    .map(|x| format!("[{}]({})", x.name, x.url))
                    .collect();
                let _ = writeln!(s, "- {}: {}", m.references, refs.join(" · "));
            }
            let _ = writeln!(s);
        }
    }
    let mut out = s.trim_end().to_string();
    out.push('\n');
    out
}

fn check(path: &str, expected: &str) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    if std::env::var_os("SCORAS_PQC_BLESS").is_some() {
        std::fs::write(&p, expected).unwrap();
        return;
    }
    // Compare without carriage returns, so a CRLF checkout does not fail.
    let actual = std::fs::read_to_string(&p)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        actual == expected,
        "{path} is out of date with its catalog; run: SCORAS_PQC_BLESS=1 cargo test --test docs_sync"
    );
}

#[test]
fn rules_reference_is_up_to_date() {
    check("docs/RULES.md", &render(Lang::En, &EN, "../"));
}

#[test]
fn portuguese_rules_reference_is_up_to_date() {
    check("docs/pt-BR/REGRAS.md", &render(Lang::Pt, &PT, "../../"));
}

#[test]
fn algorithm_reference_is_up_to_date() {
    check("docs/ALGORITHMS.md", &render_algorithms(Lang::En, &ALG_EN));
}

#[test]
fn portuguese_algorithm_reference_is_up_to_date() {
    check(
        "docs/pt-BR/ALGORITMOS.md",
        &render_algorithms(Lang::Pt, &ALG_PT),
    );
}

struct AlgWords {
    title: &'static str,
    generated: &'static str,
    intro: &'static str,
    sections: [(Primitive, &'static str); 6],
    algorithm: &'static str,
    also: &'static str,
    variants: &'static str,
    oid: &'static str,
    registry: &'static str,
    not_in_registry: &'static str,
    sources: &'static str,
    document: &'static str,
    consulted: &'static str,
}

const ALG_EN: AlgWords = AlgWords {
    title: "Algorithm catalog",
    generated: "Generated from `catalog/algorithms.toml` by `tests/docs_sync.rs`; do not edit by hand. After changing the catalog run `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.",
    intro: "The algorithms Scoras PQC recognizes and how it classifies them. When the text a rule matched names one of them (by name, alias or variant; case, spaces, `-` and `_` are ignored), the finding carries this classification instead of the rule's generic one; a variant also fills `asset.parameter`. **Quantum status:** vulnerable (broken by Shor's algorithm on a cryptographically relevant quantum computer), weakened (quantum search lowers the security margin in theory, but NIST still approves it), safe, or hybrid (a classical and a post-quantum algorithm combined). **Classical status:** acceptable (approved for new use), deprecated (being retired: limited, legacy-only or not approved), or broken (practical attacks, or disallowed for this use); a dash means it depends on parameters a pattern cannot see, such as key size. Every entry cites official documents, consulted on the date shown. This is a reference for prioritizing migration work, not a certification.",
    sections: [
        (Primitive::KeyEstablishment, "Key establishment"),
        (Primitive::Signature, "Signatures"),
        (Primitive::Cipher, "Ciphers"),
        (Primitive::CipherMode, "Cipher modes"),
        (Primitive::Hash, "Hash functions"),
        (Primitive::Protocol, "Protocols"),
    ],
    algorithm: "Algorithm",
    also: "Also matches",
    variants: "Variants",
    oid: "OID",
    registry: "CycloneDX registry family",
    not_in_registry: "Not in the CycloneDX registry",
    sources: "Sources",
    document: "Document",
    consulted: "Consulted",
};

const ALG_PT: AlgWords = AlgWords {
    title: "Catálogo de algoritmos",
    generated: "Gerado a partir de `catalog/algorithms.toml` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar o catálogo, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.",
    intro: "Os algoritmos que o Scoras PQC reconhece e como os classifica. Quando o trecho encontrado por uma regra cita um deles (pelo nome, apelido ou variante; maiúsculas, espaços, `-` e `_` não importam), o achado recebe esta classificação no lugar da classificação genérica da regra; uma variante também preenche `asset.parameter`. **Situação quântica:** vulnerável (quebrado pelo algoritmo de Shor num computador quântico criptograficamente relevante), enfraquecido (a busca quântica reduz a margem de segurança em teoria, mas o NIST continua aprovando), seguro ou híbrido (um algoritmo clássico e um pós-quântico combinados). **Situação clássica:** aceitável (aprovado para uso novo), obsoleto (em retirada: limitado, só legado ou não aprovado) ou quebrado (ataques práticos, ou proibido para este uso); um traço indica que depende de parâmetros que um padrão de texto não vê, como o tamanho da chave. Cada item cita documentos oficiais, consultados na data indicada. É uma referência para priorizar a migração, não uma certificação.",
    sections: [
        (Primitive::KeyEstablishment, "Estabelecimento de chaves"),
        (Primitive::Signature, "Assinaturas"),
        (Primitive::Cipher, "Cifras"),
        (Primitive::CipherMode, "Modos de cifra"),
        (Primitive::Hash, "Funções de hash"),
        (Primitive::Protocol, "Protocolos"),
    ],
    algorithm: "Algoritmo",
    also: "Também reconhece",
    variants: "Variantes",
    oid: "OID",
    registry: "Família no registro CycloneDX",
    not_in_registry: "Fora do registro CycloneDX",
    sources: "Fontes",
    document: "Documento",
    consulted: "Consultado em",
};

/// "NIST IR 8547" from "NIST IR 8547, Transition to ...".
fn short_title(title: &str) -> &str {
    title.split(", ").next().unwrap_or(title)
}

fn render_algorithms(lang: Lang, w: &AlgWords) -> String {
    let m = messages(lang);
    let c = catalog();
    let dash = "\u{2013}";
    let mut s = String::new();
    let _ = writeln!(s, "# {}\n", w.title);
    let _ = writeln!(s, "<!-- {} -->\n", w.generated);
    let _ = writeln!(s, "{}\n", w.intro);
    for (primitive, title) in w.sections {
        let all: Vec<&Algorithm> = c
            .algorithms
            .iter()
            .filter(|a| a.primitive == primitive)
            .collect();
        assert!(!all.is_empty(), "no algorithms for {primitive:?}");
        let _ = writeln!(s, "## {title}\n");
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} |\n|---|---|---|---|---|",
            w.algorithm, m.quantum_status, m.classical_status, m.replacement, m.deadline
        );
        for a in &all {
            let deadline = a.deadline().map(|d| {
                m.deadline_text
                    .replace("{deprecated}", &d.deprecated_after.to_string())
                    .replace("{disallowed}", &d.disallowed_after.to_string())
                    .replace("{source}", &d.source)
            });
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} |",
                a.name,
                a.quantum.map(|q| m.quantum_label(q)).unwrap_or(dash),
                a.classical.map(|q| m.classical_label(q)).unwrap_or(dash),
                a.replacement.as_ref().map(|r| r.get(lang)).unwrap_or(dash),
                deadline.as_deref().unwrap_or(dash),
            );
        }
        let _ = writeln!(s);
        for a in &all {
            let mut parts = Vec::new();
            if !a.aliases.is_empty() {
                let list: Vec<String> = a.aliases.iter().map(|x| format!("`{x}`")).collect();
                parts.push(format!("{}: {}", w.also, list.join(", ")));
            }
            if !a.variants.is_empty() {
                let list: Vec<String> = a
                    .variants
                    .iter()
                    .map(|v| {
                        if normalize(&v.alias) == normalize(&v.parameter) {
                            format!("`{}`", v.alias)
                        } else {
                            format!("`{}` ({})", v.alias, v.parameter)
                        }
                    })
                    .collect();
                parts.push(format!("{}: {}", w.variants, list.join(", ")));
            }
            if !a.registry.is_empty() {
                let list: Vec<String> = a.registry.iter().map(|x| format!("`{x}`")).collect();
                parts.push(format!("{}: {}", w.registry, list.join(", ")));
            }
            if let Some(u) = &a.unregistered {
                parts.push(format!(
                    "{}: {}",
                    w.not_in_registry,
                    u.get(lang).trim_end_matches('.')
                ));
            }
            if let Some(oid) = &a.oid {
                parts.push(format!("{}: `{oid}`", w.oid));
            }
            if !a.parameter_oids.is_empty() {
                let list: Vec<String> = a
                    .parameter_oids
                    .iter()
                    .map(|(p, oid)| format!("`{oid}` ({p})"))
                    .collect();
                parts.push(format!("{}: {}", w.oid, list.join(", ")));
            }
            if let Some(n) = &a.note {
                parts.push(n.get(lang).trim_end_matches('.').to_string());
            }
            let refs: Vec<String> = a
                .sources
                .iter()
                .map(|id| {
                    let src = &c.sources[id];
                    format!("[{}]({})", short_title(&src.title), src.url)
                })
                .collect();
            parts.push(format!("{}: {}", w.sources, refs.join(", ")));
            let _ = writeln!(s, "- **{}**. {}.", a.name, parts.join(". "));
        }
        let _ = writeln!(s);
    }
    let _ = writeln!(s, "## {}\n", w.sources);
    let _ = writeln!(s, "| {} | {} |\n|---|---|", w.document, w.consulted);
    for src in c.sources.values() {
        let _ = writeln!(s, "| [{}]({}) | {} |", src.title, src.url, src.consulted);
    }
    s
}

struct PolicyWords {
    title: &'static str,
    generated: &'static str,
    intro: &'static str,
    sources: &'static str,
    document: &'static str,
    consulted: &'static str,
    algorithms: &'static str,
    deprecated_from: &'static str,
    disallowed_from: &'static str,
    source: &'static str,
    reading: &'static str,
    no_rules: &'static str,
}

const POL_EN: PolicyWords = PolicyWords {
    title: "Policy profiles",
    generated: "Generated from `catalog/policy.toml` by `tests/docs_sync.rs`; do not edit by hand. After changing the policy run `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.",
    intro: "`scan` and `cert` take `--policy PROFILE[,PROFILE]` (and `--policy-date YYYY-MM-DD`, to evaluate as of another day). Each finding that names an algorithm a profile has dates for gets `policy: [{ profile, status, date, source }]`, and the report gets a summary per profile. `status` is `allowed`, `deprecated` or `disallowed` on the day evaluated; `date` is the date that decides it. Reports say \"does not meet profile X as of DATE according to SOURCE\". A result states what an official document sets for an algorithm; it is not a certification, a conformance claim or an audit. Findings whose algorithm a profile has no rule for are counted as not evaluated. Every date comes from an official document, read on the day shown; where none publishes a date, the profile has none.",
    sources: "Sources",
    document: "Document",
    consulted: "Consulted",
    algorithms: "Algorithms",
    deprecated_from: "Deprecated from",
    disallowed_from: "Disallowed from",
    source: "Source",
    reading: "How the source was read",
    no_rules: "No dates are defined for this profile; every finding is reported as not evaluated.",
};

const POL_PT: PolicyWords = PolicyWords {
    title: "Perfis de política",
    generated: "Gerado a partir de `catalog/policy.toml` por `tests/docs_sync.rs`; não edite à mão. Depois de mudar a política, rode `SCORAS_PQC_BLESS=1 cargo test --test docs_sync`.",
    intro: "`scan` e `cert` aceitam `--policy PERFIL[,PERFIL]` (e `--policy-date AAAA-MM-DD`, para avaliar em outro dia). Cada achado que cita um algoritmo para o qual o perfil tem datas recebe `policy: [{ profile, status, date, source }]`, e o relatório recebe um resumo por perfil. `status` é `allowed`, `deprecated` ou `disallowed` no dia avaliado; `date` é a data que o decide. Os relatórios dizem \"não atende ao perfil X em DATA, segundo FONTE\". Um resultado indica o que um documento oficial fixa para um algoritmo; não é certificação, declaração de conformidade nem auditoria. Achados cujo algoritmo o perfil não tem regra para são contados como não avaliados. Toda data vem de um documento oficial, lido no dia indicado; onde nenhum publica data, o perfil não tem.",
    sources: "Fontes",
    document: "Documento",
    consulted: "Consultado em",
    algorithms: "Algoritmos",
    deprecated_from: "Depreciado a partir de",
    disallowed_from: "Proibido a partir de",
    source: "Fonte",
    reading: "Como a fonte foi lida",
    no_rules: "Nenhuma data está definida para este perfil; todo achado é relatado como não avaliado.",
};

fn render_policy(lang: Lang, w: &PolicyWords) -> String {
    let p = scoras_pqc::policy::policy();
    let mut s = String::new();
    let _ = writeln!(s, "# {}\n", w.title);
    let _ = writeln!(s, "<!-- {} -->\n", w.generated);
    let _ = writeln!(s, "{}\n", w.intro);
    for (id, def) in &p.profiles {
        let _ = writeln!(s, "## `{id}`\n\n{}\n\n{}\n", def.title, def.note.get(lang));
        let _ = writeln!(
            s,
            "{}\n\n| {} | {} |\n|---|---|",
            w.sources, w.document, w.consulted
        );
        for sid in &def.sources {
            let src = &p.sources[sid];
            let _ = writeln!(s, "| [{}]({}) | {} |", src.title, src.url, src.consulted);
        }
        let rules: Vec<_> = p.rules.iter().filter(|r| &r.profile == id).collect();
        if rules.is_empty() {
            let _ = writeln!(s, "\n{}\n", w.no_rules);
            continue;
        }
        let _ = writeln!(
            s,
            "\n| {} | {} | {} | {} |\n|---|---|---|---|",
            w.algorithms, w.deprecated_from, w.disallowed_from, w.source
        );
        for r in &rules {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} |",
                if r.parameters.is_empty() {
                    r.algorithms.join(", ")
                } else {
                    r.parameters.join(", ")
                },
                r.deprecated_from,
                r.disallowed_from,
                p.sources[&r.source].name
            );
        }
        let _ = writeln!(s);
        for r in &rules {
            let _ = writeln!(s, "{}: {}\n", w.reading, r.note.get(lang));
        }
    }
    s
}

#[test]
fn policy_reference_is_up_to_date() {
    check("docs/POLICY.md", &render_policy(Lang::En, &POL_EN));
}

#[test]
fn portuguese_policy_reference_is_up_to_date() {
    check("docs/pt-BR/POLITICAS.md", &render_policy(Lang::Pt, &POL_PT));
}
