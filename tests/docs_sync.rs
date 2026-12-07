// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The rule reference (`docs/RULES.md`, `docs/pt-BR/REGRAS.md`) is generated
//! from `src/catalog.rs`, so documentation and behaviour cannot drift apart.
//! After changing the catalog, regenerate with:
//!
//! ```sh
//! SCORAS_PQC_BLESS=1 cargo test --test docs_sync
//! ```

use std::fmt::Write as _;
use std::path::Path;

use scoras_pqc::catalog::{RULES, RuleMeta, category_text};
use scoras_pqc::i18n::{Lang, messages};
use scoras_pqc::model::Category;
use scoras_pqc::output::md::rule_facts;

const LIVE_RULES: &[&str] = &[
    "tls-no-hybrid-kex",
    "tls-hybrid-kex",
    "tls-certificate-expiring",
    "tls-unreachable",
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
    intro: "Severity is migration priority, not exploitability. Within each level, key establishment exposed to harvest-now-decrypt-later is listed first. Confidence reflects the detection method (high: measured handshake; medium: specific pattern; low: heuristic) and never changes the severity that `--fail-on` uses. The family groups rules as `domain.topic`. Quantum and classical status are given when they hold for everything the rule matches; the deadline is the published transition date. Detection is pattern-based and reports false positives; findings can be suppressed with a `.pqcignore` file (see [USAGE.md](USAGE.md#ignoring-findings-pqcignore)). Secrets and fixed keys found in test paths (`tests/`, `test_*`, `*.spec.*` and similar) keep their rule id but are reported in the category `secret-in-test` with low severity.",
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
    intro: "Severidade indica prioridade de migração, não explorabilidade. Em cada nível, o estabelecimento de chaves exposto a coletar-agora-decifrar-depois aparece primeiro. A confiança reflete o método de detecção (alta: handshake medido; média: padrão específico; baixa: heurística) e nunca muda a severidade usada pelo `--fail-on`. A família agrupa as regras como `domínio.tema`. As situações quântica e clássica aparecem quando valem para tudo o que a regra encontra; o prazo é a data de transição publicada. A detecção é por padrões de texto e tem falsos positivos; achados podem ser suprimidos com um arquivo `.pqcignore` (veja [USAGE.md](../USAGE.md#ignoring-findings-pqcignore)). Segredos e chaves fixas em caminhos de teste (`tests/`, `test_*`, `*.spec.*` e semelhantes) mantêm o id da regra, mas aparecem na categoria `secret-in-test` com severidade baixa.",
    index: "Índice",
    command: "Comando",
    cwe: "CWE",
    fixtures: "Fixtures",
    none: "nenhum",
    by_category: "Regras por categoria",
};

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
    let _ = writeln!(s, "# {}\n", w.title);
    let _ = writeln!(s, "<!-- {} -->\n", w.generated);
    let _ = writeln!(
        s,
        "{}\n",
        match lang {
            Lang::En => format!(
                "Scoras PQC ships **{} rules**: {statics} for `scan` (static, offline) and {} for `tls` (live probe).",
                RULES.len(),
                LIVE_RULES.len()
            ),
            Lang::Pt => format!(
                "O Scoras PQC traz **{} regras**: {statics} para `scan` (estática, offline) e {} para `tls` (sonda ao vivo).",
                RULES.len(),
                LIVE_RULES.len()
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
            let cmd = if LIVE_RULES.contains(&r.id) {
                "tls"
            } else {
                "scan"
            };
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
            let cmd = if LIVE_RULES.contains(&r.id) {
                "tls"
            } else {
                "scan"
            };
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
        "{path} is out of date with src/catalog.rs; run: SCORAS_PQC_BLESS=1 cargo test --test docs_sync"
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
