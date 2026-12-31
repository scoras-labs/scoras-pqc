// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Markdown reports, localized (English or Portuguese).
//!
//! Evidence comes from the scanned code, so every cell is escaped: pipes do
//! not break tables and HTML is shown as text, never rendered.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::{MD_MAX_FINDINGS, ScanReport, SshReport, TlsReport, files, severity_counts};
use crate::catalog::{self, category_text};
use crate::i18n::{Lang, Messages, fill, messages};
use crate::model::{Category, Context, Finding};
use crate::scan::suppress::{Suppression, SuppressionStatus};
use crate::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

/// Escape text for a Markdown table cell.
pub fn cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '|' => out.push_str("\\|"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' => out.push_str("\\\\"),
            '`' => out.push('\''),
            '\n' | '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A cell rendered as inline code (evidence, paths). Backticks inside are
/// replaced so the code span cannot be closed early.
fn code(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let inner = s
        .replace('`', "'")
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ");
    format!("`{inner}`")
}

fn footer(s: &mut String, m: &Messages) {
    let _ = writeln!(
        s,
        "\n---\n\n<sub>{}</sub>",
        cell(&fill(
            m.footer,
            &[
                ("version", &VERSION),
                ("vendor", &VENDOR),
                ("url", &REPO_URL)
            ]
        ))
    );
}

fn nist(s: &mut String, m: &Messages) {
    let _ = writeln!(s, "\n## {}\n", m.nist_heading);
    for p in m.nist_points {
        let _ = writeln!(s, "- {p}");
    }
}

fn severity_table(s: &mut String, findings: &[Finding], m: &Messages) {
    let _ = writeln!(s, "| {} | {} |\n|---|---:|", m.severity, m.findings);
    for (sev, n) in severity_counts(findings) {
        let _ = writeln!(s, "| {} | {n} |", m.severity_label(sev));
    }
}

fn category_table(s: &mut String, findings: &[Finding], m: &Messages, lang: Lang) {
    let present: Vec<(Category, usize)> = Category::ALL
        .iter()
        .map(|c| (*c, findings.iter().filter(|f| f.category == *c).count()))
        .filter(|(_, n)| *n > 0)
        .collect();
    if present.is_empty() {
        return;
    }
    let _ = writeln!(s, "\n| {} | {} |\n|---|---:|", m.category, m.findings);
    for (c, n) in present {
        let _ = writeln!(s, "| {} | {n} |", category_text(c).0.get(lang));
    }
}

fn context_table(s: &mut String, findings: &[Finding], m: &Messages) {
    let outside = findings.iter().filter(|f| !f.in_production()).count();
    if outside == 0 {
        return;
    }
    let _ = writeln!(s, "\n| {} | {} |\n|---|---:|", m.context, m.findings);
    for c in Context::ALL {
        let n = findings
            .iter()
            .filter(|f| f.context.unwrap_or(Context::Production) == c)
            .count();
        if n > 0 {
            let _ = writeln!(s, "| {} | {n} |", m.context_label(c));
        }
    }
    let _ = writeln!(s, "\n{}", fill(m.outside_note, &[("n", &outside)]));
}

/// Inline suppressions: every marker, with its reason and what it did.
fn suppressions_section(s: &mut String, marks: &[Suppression], m: &Messages) {
    if marks.is_empty() {
        return;
    }
    let _ = writeln!(
        s,
        "\n## {}\n\n{}\n",
        m.suppressions_heading, m.suppressions_note
    );
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} | {} |\n|---|---|---|---|---|---:|",
        m.location, m.rules, m.reason, m.until, m.status, m.findings
    );
    for x in marks {
        let state = match x.status {
            SuppressionStatus::Active => m.suppression_states[0],
            SuppressionStatus::Expired => m.suppression_states[1],
            SuppressionStatus::Rejected => m.suppression_states[2],
        };
        let state = match &x.problem {
            Some(p) => format!("{state}: {}", cell(p)),
            None => state.to_string(),
        };
        let rules: Vec<String> = x.rules.iter().map(|r| code(r)).collect();
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {state} | {} |",
            code(&format!("{}:{}", x.file, x.line)),
            rules.join(", "),
            x.reason.as_deref().map_or_else(|| "–".to_string(), cell),
            x.until.as_deref().unwrap_or("–"),
            x.findings.len()
        );
    }
}

/// The cryptographic inventory: one row per algorithm, post-quantum and
/// hybrid first.
fn inventory_section(s: &mut String, findings: &[Finding], m: &Messages) {
    let rows = super::inventory(findings);
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(s, "\n## {}\n\n{}\n", m.inventory_heading, m.inventory_note);
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} | {} |\n|---|---|---|---|---:|---:|",
        m.algorithm, m.primitive, m.quantum_status, m.parameters, m.findings, m.locations
    );
    for r in rows {
        let status = r.quantum_status.map(|q| m.quantum_label(q)).unwrap_or("–");
        let params = if r.parameters.is_empty() {
            "–".to_string()
        } else {
            r.parameters
                .iter()
                .map(|p| cell(p))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            s,
            "| {} | `{}` | {status} | {params} | {} | {} |",
            cell(&r.algorithm),
            r.primitive.as_str(),
            r.findings,
            r.locations
        );
    }
}

/// One row per `--policy` profile, then one statement per algorithm that a
/// profile deprecates or disallows. Never claims conformance.
fn policy_section(s: &mut String, r: &ScanReport<'_>, m: &Messages, lang: Lang) {
    if r.policy.is_empty() {
        return;
    }
    let _ = writeln!(
        s,
        "
## {}

{}
",
        m.policy_heading, m.policy_note
    );
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} | {} | {} |
|---|---|---:|---:|---:|---:|---:|",
        m.policy_profile,
        m.policy_as_of,
        m.policy_evaluated,
        m.policy_allowed,
        m.policy_deprecated,
        m.policy_disallowed,
        m.policy_not_evaluated
    );
    for p in r.policy {
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} | {} | {} | {} |",
            p.profile, p.as_of, p.evaluated, p.allowed, p.deprecated, p.disallowed, p.not_evaluated
        );
    }
    for p in r.policy {
        let _ = writeln!(
            s,
            "
### `{}`

{}
",
            p.profile,
            cell(&p.title)
        );
        let mut seen: Vec<(String, crate::policy::PolicyResult)> = Vec::new();
        for f in r.findings {
            let Some(alg) = f
                .asset
                .as_ref()
                .and_then(|a| crate::policy::subject(a, &p.profile))
            else {
                continue;
            };
            for x in f.policy.iter().filter(|x| x.profile == p.profile) {
                if x.status != crate::policy::PolicyStatus::Allowed
                    && !seen.iter().any(|(a, y)| a == alg && y == x)
                {
                    seen.push((alg.to_string(), x.clone()));
                }
            }
        }
        for (alg, x) in &seen {
            let _ = writeln!(s, "- {}", crate::policy::statement(alg, x, &p.as_of, lang));
        }
        let _ = writeln!(
            s,
            "
{}: {}",
            m.policy_sources,
            source_list(p)
        );
        let _ = writeln!(
            s,
            "
{}",
            cell(&p.note)
        );
    }
}

fn source_list(p: &crate::policy::ProfileSummary) -> String {
    p.sources
        .iter()
        .map(|x| format!("[{}]({}) ({})", cell(&x.name), x.url, x.consulted))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A findings table; outside production code it adds a context column.
fn findings_table(
    s: &mut String,
    heading: &str,
    findings: &[&Finding],
    m: &Messages,
    more_in: &str,
    lang: Lang,
) {
    let with_context = findings.iter().any(|f| !f.in_production());
    let _ = writeln!(s, "\n## {heading}\n");
    let (context_head, context_rule) = if with_context {
        (format!(" {} |", m.context), "---|")
    } else {
        (String::new(), "")
    };
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} | {} |{context_head}\n|---|---|---|---|---|---|{context_rule}",
        m.severity, m.confidence, m.category, m.rule, m.location, m.evidence
    );
    for f in findings.iter().take(MD_MAX_FINDINGS) {
        let context_cell = if with_context {
            format!(
                " {} |",
                m.context_label(f.context.unwrap_or(Context::Production))
            )
        } else {
            String::new()
        };
        let _ = writeln!(
            s,
            "| {} | {} | {} | `{}` | {} | {} |{context_cell}",
            m.severity_label(f.severity),
            m.confidence_label(f.confidence),
            category_text(f.category).0.get(lang),
            f.rule,
            code(&f.location()),
            code(&f.evidence)
        );
    }
    if findings.len() > MD_MAX_FINDINGS {
        let _ = writeln!(
            s,
            "\n{}",
            fill(
                m.truncated,
                &[
                    ("n", &(findings.len() - MD_MAX_FINDINGS)),
                    ("files", &more_in)
                ]
            )
        );
    }
}

fn rules_section(s: &mut String, findings: &[Finding], m: &Messages, lang: Lang) {
    let fired: BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    // Catalog order keeps related rules together.
    let rules: Vec<_> = catalog::RULES
        .iter()
        .filter(|r| fired.contains(r.id))
        .collect();
    if rules.is_empty() {
        return;
    }
    let _ = writeln!(s, "\n## {}\n", m.rules_heading);
    for r in rules {
        let _ = writeln!(s, "### `{}`: {}\n", r.id, r.title.get(lang));
        let mut meta = m.severity_label(r.severity).to_string();
        if let Some(cwe) = r.cwe {
            let num = cwe.trim_start_matches("CWE-");
            let _ = write!(
                meta,
                " · [{cwe}](https://cwe.mitre.org/data/definitions/{num}.html)"
            );
        }
        let _ = writeln!(s, "**{}:** {meta}\n", m.severity);
        let _ = writeln!(s, "{}\n", rule_facts(r, m, lang).join(" · "));
        let _ = writeln!(s, "**{}:** {}\n", m.remediation, r.remediation.get(lang));
        if !r.references.is_empty() {
            let refs: Vec<String> = r
                .references
                .iter()
                .map(|x| format!("[{}]({})", x.name, x.url))
                .collect();
            let _ = writeln!(s, "**{}:** {}\n", m.references, refs.join(" · "));
        }
    }
}

/// Family, confidence, statuses, replacement and deadline of a rule, as
/// `**label:** value` items.
pub fn rule_facts(r: &catalog::RuleMeta, m: &Messages, lang: Lang) -> Vec<String> {
    let mut facts = vec![
        format!("**{}:** `{}`", m.family, r.family),
        format!("**{}:** {}", m.confidence, m.confidence_label(r.confidence)),
    ];
    if let Some(q) = r.quantum {
        facts.push(format!("**{}:** {}", m.quantum_status, m.quantum_label(q)));
    }
    if let Some(c) = r.classical {
        facts.push(format!(
            "**{}:** {}",
            m.classical_status,
            m.classical_label(c)
        ));
    }
    if let Some(t) = r.replacement {
        facts.push(format!("**{}:** {}", m.replacement, t.get(lang)));
    }
    if let Some(d) = r.deadline {
        facts.push(format!(
            "**{}:** {}",
            m.deadline,
            fill(
                m.deadline_text,
                &[
                    ("deprecated", &d.deprecated_after),
                    ("disallowed", &d.disallowed_after),
                    ("source", &d.source),
                ]
            )
        ));
    }
    facts
}

fn categories_section(s: &mut String, findings: &[Finding], m: &Messages, lang: Lang) {
    let present: Vec<Category> = Category::ALL
        .iter()
        .copied()
        .filter(|c| findings.iter().any(|f| f.category == *c))
        .collect();
    if present.is_empty() {
        return;
    }
    let _ = writeln!(s, "\n## {}\n", m.categories_heading);
    for c in present {
        let (title, desc) = category_text(c);
        let _ = writeln!(s, "- **{}:** {}", title.get(lang), desc.get(lang));
    }
}

/// `report.md`.
pub fn scan(r: &ScanReport<'_>, lang: Lang) -> String {
    let m = messages(lang);
    let mut s = String::new();
    let title = if r.cert {
        m.certcmd_title
    } else {
        m.scan_title
    };
    let _ = writeln!(s, "# {title}\n");
    let _ = writeln!(s, "> {}\n", m.disclaimer);
    let _ = writeln!(s, "| | |\n|---|---|");
    let gitignore = m.gitignore_states[match r.gitignore {
        crate::scan::Gitignore::Applied => 0,
        crate::scan::Gitignore::NoRepository => 1,
        crate::scan::Gitignore::Disabled => 2,
    }];
    let config = r.config.map_or_else(|| m.none.to_string(), code);
    let in_code: usize = r.suppressions.iter().map(|s| s.findings.len()).sum();
    let baseline = r.baseline.map_or_else(
        || m.none.to_string(),
        |(file, a)| {
            fill(
                m.baseline_value,
                &[
                    ("file", &code(file)),
                    ("known", &a.known),
                    ("missing", &a.not_reported),
                ],
            )
        },
    );
    let rows: [(&str, String); 12] = [
        (m.target, code(r.root)),
        (m.generated, r.generated_at.clone()),
        (m.version, format!("{TOOL_NAME} {VERSION}")),
        (m.files_scanned, r.files_scanned.to_string()),
        (m.files_skipped, r.files_skipped.to_string()),
        (m.files_ignored, r.files_ignored.to_string()),
        (m.findings_ignored, r.findings_ignored.to_string()),
        (m.findings_suppressed_in_code, in_code.to_string()),
        (m.baseline, baseline),
        (m.gitignore, gitignore.to_string()),
        (m.config, config),
        (m.duration, format!("{:.2} s", r.duration_secs)),
    ];
    // `cert` reads the files given: no walk, ignore file, baseline or
    // configuration to report.
    let cert_rows = [
        m.target,
        m.generated,
        m.version,
        m.files_scanned,
        m.duration,
    ];
    for (k, v) in rows {
        if !r.cert || cert_rows.contains(&k) {
            let _ = writeln!(s, "| {k} | {v} |");
        }
    }
    let _ = writeln!(s, "\n## {}\n", m.summary);
    severity_table(&mut s, r.findings, m);
    category_table(&mut s, r.findings, m, lang);
    context_table(&mut s, r.findings, m);
    let _ = writeln!(s, "\n{}", m.severity_note);
    if r.findings.is_empty() {
        let _ = writeln!(s, "\n{}", m.no_findings);
    } else {
        let more_in = format!("`{}`, `{}`", files::SCAN_JSON, files::SCAN_CSV);
        inventory_section(&mut s, r.findings, m);
        policy_section(&mut s, r, m, lang);
        let (inside, outside): (Vec<&Finding>, Vec<&Finding>) =
            r.findings.iter().partition(|f| f.in_production());
        if !inside.is_empty() {
            findings_table(&mut s, m.findings_heading, &inside, m, &more_in, lang);
        }
        if !outside.is_empty() {
            findings_table(&mut s, m.outside_heading, &outside, m, &more_in, lang);
        }
        rules_section(&mut s, r.findings, m, lang);
        categories_section(&mut s, r.findings, m, lang);
    }
    suppressions_section(&mut s, r.suppressions, m);
    nist(&mut s, m);
    footer(&mut s, m);
    tidy(s)
}

/// `tls-report.md`.
pub fn tls(r: &TlsReport<'_>, lang: Lang) -> String {
    let m = messages(lang);
    let mut s = String::new();
    let reachable = r.summaries.iter().filter(|x| x.reachable()).count();
    let hybrid = r.summaries.iter().filter(|x| x.hybrid).count();
    let _ = writeln!(s, "# {}\n", m.tls_title);
    let _ = writeln!(s, "> {}\n", m.disclaimer);
    let _ = writeln!(s, "| | |\n|---|---|");
    let groups: Vec<String> = r.offered_groups.iter().map(|g| code(g)).collect();
    let rows: [(&str, String); 8] = [
        (m.generated, r.generated_at.clone()),
        (m.version, format!("{TOOL_NAME} {VERSION}")),
        (m.endpoints, r.summaries.len().to_string()),
        (m.reachable, reachable.to_string()),
        (m.hybrid, hybrid.to_string()),
        (m.rounds, r.rounds.to_string()),
        (m.groups_offered, groups.join(", ")),
        (m.duration, format!("{:.2} s", r.duration_secs)),
    ];
    for (k, v) in rows {
        let _ = writeln!(s, "| {k} | {v} |");
    }
    let _ = writeln!(s, "\n{}", m.tls_method);

    let _ = writeln!(s, "\n## {}\n", m.readiness_heading);
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} | {} |\n|---|---:|---:|---:|---:|---:|",
        m.category, m.endpoints, m.reachable, m.hybrid, m.share, m.pq_certificates
    );
    for c in &r.categories {
        let share = if c.reachable == 0 {
            "-".to_string()
        } else {
            format!("{:.0}%", 100.0 * c.hybrid as f64 / c.reachable as f64)
        };
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {share} | {} |",
            cell(&c.category),
            c.hosts,
            c.reachable,
            c.hybrid,
            c.post_quantum_certificates
        );
    }

    let _ = writeln!(s, "\n## {}\n", m.endpoints);
    let up: Vec<_> = r.summaries.iter().filter(|x| x.reachable()).collect();
    if !up.is_empty() {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n|---|---|---|---|---|---|---|---:|",
            m.endpoint,
            m.category,
            m.key_exchange,
            m.hybrid,
            m.tls_version,
            m.cert_key,
            m.cert_signature,
            m.expires_days
        );
        for x in up {
            let verdict = if x.hybrid {
                m.yes.to_string()
            } else if x.hybrid_rounds > 0 {
                fill(
                    m.partial,
                    &[("h", &x.hybrid_rounds), ("n", &x.successful_rounds)],
                )
            } else {
                m.no.to_string()
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {verdict} | {} | {} | {} | {} |",
                code(&format!("{}:{}", host_display(&x.host), x.port)),
                cell(&x.category),
                code(&x.key_exchange),
                cell(&x.tls_version),
                cell(&x.cert_key),
                cell(&x.cert_signature),
                x.cert_days_to_expiry
                    .map(|d| d.to_string())
                    .unwrap_or_default()
            );
        }
    }
    let down: Vec<_> = r.summaries.iter().filter(|x| !x.reachable()).collect();
    if !down.is_empty() {
        let _ = writeln!(
            s,
            "\n| {} | {} | {} |\n|---|---|---|",
            m.endpoint, m.category, m.error
        );
        for x in down {
            let _ = writeln!(
                s,
                "| {} | {} | {} |",
                code(&format!("{}:{}", host_display(&x.host), x.port)),
                cell(&x.category),
                cell(x.error.as_deref().unwrap_or(m.unreachable))
            );
        }
    }
    let _ = writeln!(s, "\n{}", m.cert_note);

    let _ = writeln!(s, "\n## {}\n", m.summary);
    severity_table(&mut s, r.findings, m);
    let _ = writeln!(s, "\n{}", m.severity_note);
    if !r.findings.is_empty() {
        let more_in = format!("`{}`", files::TLS_JSON);
        let all: Vec<&Finding> = r.findings.iter().collect();
        findings_table(&mut s, m.findings_heading, &all, m, &more_in, lang);
        rules_section(&mut s, r.findings, m, lang);
    }
    nist(&mut s, m);
    footer(&mut s, m);
    tidy(s)
}

/// What the counts of the inputs do not show on their own: files that share a
/// root, and endpoints that a later file replaced.
pub fn report_notes(r: &crate::report::Merged, m: &Messages) -> Vec<String> {
    let mut notes: Vec<String> = r
        .shared_roots()
        .into_iter()
        .map(|(root, files)| {
            let files: Vec<String> = files.into_iter().map(code).collect();
            // The file names go in first: a root may contain braces.
            let text = fill(m.report_same_root, &[("files", &files.join(", "))]);
            text.replace("`{root}`", &code(root))
        })
        .collect();
    notes.extend(
        r.inputs
            .iter()
            .filter(|i| i.superseded_endpoints > 0)
            .map(|i| {
                let n = i.superseded_endpoints;
                fill(m.report_superseded, &[("n", &n), ("file", &code(&i.file))])
            }),
    );
    notes
}

/// `consolidated.md`: the merged inputs of `report`.
pub fn report(r: &crate::report::Merged, lang: Lang) -> String {
    let m = messages(lang);
    let mut s = String::new();
    let _ = writeln!(s, "# {}\n", m.report_title);
    let _ = writeln!(s, "> {}\n", m.disclaimer);
    let _ = writeln!(s, "{}\n", m.report_note);
    let _ = writeln!(s, "| | |\n|---|---|");
    let _ = writeln!(s, "| {} | {} |", m.generated, r.generated_at);
    let _ = writeln!(s, "| {} | {TOOL_NAME} {VERSION} |", m.version);
    let _ = writeln!(s, "| {} | {} |", m.findings, r.findings.len());
    let _ = writeln!(s, "| {} | {} |", m.endpoints, r.endpoints.len());
    let _ = writeln!(s, "\n## {}\n", m.report_inputs);
    let _ = writeln!(
        s,
        "| {} | {} | {} | {} | {} |\n|---|---|---|---:|---:|",
        m.report_file, m.report_kind, m.generated, m.findings, m.endpoints
    );
    for i in &r.inputs {
        let _ = writeln!(
            s,
            "| {} | `{}` | {} | {} | {} |",
            code(&i.file),
            i.kind.as_str(),
            cell(&i.generated_at),
            i.findings,
            i.endpoints
        );
    }
    for note in report_notes(r, m) {
        let _ = writeln!(s, "\n{note}");
    }
    if !r.skipped.is_empty() {
        let _ = writeln!(s, "\n## {}\n", m.report_skipped);
        let _ = writeln!(s, "| {} | {} |\n|---|---|", m.report_file, m.report_reason);
        for k in &r.skipped {
            let _ = writeln!(s, "| {} | {} |", code(&k.file), cell(&k.reason));
        }
    }
    let _ = writeln!(s, "\n## {}\n", m.summary);
    severity_table(&mut s, &r.findings, m);
    category_table(&mut s, &r.findings, m, lang);
    let _ = writeln!(s, "\n{}", m.severity_note);
    if !r.endpoints.is_empty() {
        let _ = writeln!(s, "\n## {}\n", m.endpoints);
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} |\n|---|---|---|---|---|---|",
            m.endpoint, m.tls_version, m.key_exchange, m.hybrid, m.cert_key, m.cert_signature
        );
        for x in &r.endpoints {
            let at = code(&format!("{}:{}", host_display(&x.host), x.port));
            if !x.reachable() {
                let _ = writeln!(
                    s,
                    "| {at} | | | | | {} |",
                    cell(x.error.as_deref().unwrap_or(m.unreachable))
                );
                continue;
            }
            let _ = writeln!(
                s,
                "| {at} | {} | {} | {} | {} | {} |",
                cell(&x.tls_version),
                code(&x.key_exchange),
                if x.hybrid { m.yes } else { m.no },
                cell(&x.cert_key),
                cell(&x.cert_signature)
            );
        }
        let _ = writeln!(s, "\n{}", m.cert_note);
    }
    if r.findings.is_empty() {
        let _ = writeln!(s, "\n{}", m.no_findings);
    } else {
        let more_in = format!("`{}`", files::REPORT_JSON);
        inventory_section(&mut s, &r.findings, m);
        let (inside, outside): (Vec<&Finding>, Vec<&Finding>) =
            r.findings.iter().partition(|f| f.in_production());
        if !inside.is_empty() {
            findings_table(&mut s, m.findings_heading, &inside, m, &more_in, lang);
        }
        if !outside.is_empty() {
            findings_table(&mut s, m.outside_heading, &outside, m, &more_in, lang);
        }
        rules_section(&mut s, &r.findings, m, lang);
    }
    nist(&mut s, m);
    footer(&mut s, m);
    tidy(s)
}

/// One offered algorithm: the name sent, then what the catalog says.
fn offered_line(o: &crate::ssh::Offered, m: &Messages) -> String {
    let Some(algorithm) = &o.algorithm else {
        return format!("- {}", code(&o.name));
    };
    let mut what = algorithm.clone();
    if let Some(p) = &o.parameter {
        what = format!("{what} {p}");
    }
    let status: Vec<&str> = [
        o.quantum_status.map(|q| m.quantum_label(q)),
        o.classical_status.map(|c| m.classical_label(c)),
    ]
    .into_iter()
    .flatten()
    .collect();
    if status.is_empty() {
        format!("- {} → {}", code(&o.name), cell(&what))
    } else {
        format!(
            "- {} → {} · {}",
            code(&o.name),
            cell(&what),
            status.join(" · ")
        )
    }
}

/// `ssh-report.md`.
pub fn ssh(r: &SshReport<'_>, lang: Lang) -> String {
    let m = messages(lang);
    let mut s = String::new();
    let reachable = r.observations.iter().filter(|x| x.reachable()).count();
    let hybrid = r.observations.iter().filter(|x| x.hybrid).count();
    let _ = writeln!(s, "# {}\n", m.ssh_title);
    let _ = writeln!(s, "> {}\n", m.disclaimer);
    let _ = writeln!(s, "| | |\n|---|---|");
    let rows: [(&str, String); 6] = [
        (m.generated, r.generated_at.clone()),
        (m.version, format!("{TOOL_NAME} {VERSION}")),
        (m.endpoints, r.observations.len().to_string()),
        (m.reachable, reachable.to_string()),
        (m.hybrid, hybrid.to_string()),
        (m.duration, format!("{:.2} s", r.duration_secs)),
    ];
    for (k, v) in rows {
        let _ = writeln!(s, "| {k} | {v} |");
    }
    let _ = writeln!(s, "\n{}", m.ssh_method);

    let _ = writeln!(s, "\n## {}\n", m.endpoints);
    let up: Vec<_> = r.observations.iter().filter(|x| x.reachable()).collect();
    if !up.is_empty() {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} |\n|---|---|---|---|---|",
            m.endpoint, m.category, m.ssh_software, m.ssh_preferred, m.hybrid
        );
        for x in &up {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} |",
                code(&format!("{}:{}", host_display(&x.host), x.port)),
                cell(&x.category),
                cell(&x.software),
                code(&x.preferred_kex),
                if x.hybrid { m.yes } else { m.no }
            );
        }
    }
    let down: Vec<_> = r.observations.iter().filter(|x| !x.reachable()).collect();
    if !down.is_empty() {
        let _ = writeln!(
            s,
            "\n| {} | {} | {} |\n|---|---|---|",
            m.endpoint, m.category, m.error
        );
        for x in down {
            let _ = writeln!(
                s,
                "| {} | {} | {} |",
                code(&format!("{}:{}", host_display(&x.host), x.port)),
                cell(&x.category),
                cell(x.error.as_deref().unwrap_or(m.unreachable))
            );
        }
    }
    for x in &up {
        let _ = writeln!(
            s,
            "\n### {}\n",
            code(&format!("{}:{}", host_display(&x.host), x.port))
        );
        for (title, items) in [
            (m.key_exchange, &x.kex),
            (m.ssh_host_keys, &x.host_key),
            (m.ssh_ciphers, &x.encryption),
        ] {
            let _ = writeln!(s, "**{title}**\n");
            for item in items {
                let _ = writeln!(s, "{}", offered_line(item, m));
            }
            let _ = writeln!(s);
        }
    }

    let _ = writeln!(s, "\n## {}\n", m.summary);
    severity_table(&mut s, r.findings, m);
    let _ = writeln!(s, "\n{}", m.severity_note);
    if !r.findings.is_empty() {
        let more_in = format!("`{}`", files::SSH_JSON);
        let all: Vec<&Finding> = r.findings.iter().collect();
        findings_table(&mut s, m.findings_heading, &all, m, &more_in, lang);
        rules_section(&mut s, r.findings, m, lang);
    }
    nist(&mut s, m);
    footer(&mut s, m);
    tidy(s)
}

/// Collapse runs of blank lines left by optional sections.
fn tidy(mut s: String) -> String {
    while s.contains("\n\n\n") {
        s = s.replace("\n\n\n", "\n\n");
    }
    s
}

/// IPv6 literals are shown in brackets so `host:port` stays unambiguous.
fn host_display(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_are_escaped() {
        assert_eq!(cell("a|b<script>"), "a\\|b&lt;script&gt;");
        assert_eq!(code("x = `y` | z"), "`x = 'y' \\| z`");
        assert_eq!(code(""), "");
        assert_eq!(host_display("2001:db8::1"), "[2001:db8::1]");
    }
}
