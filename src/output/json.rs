// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Stable JSON (`schema_version` 1). Field names and enum values are part of
//! the public interface; text fields from the rule catalog are in English.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    DISCLAIMER, InventoryRow, SCHEMA_VERSION, ScanReport, SshReport, TlsReport, inventory,
    quantum_counts, severity_counts,
};
use crate::catalog::{self, Reference};
use crate::model::{Context, Finding};
use crate::scan::suppress::{Suppression, SuppressionStatus};
use crate::ssh::Observation;
use crate::tls::{CategoryRow, HostSummary, Measurement};
use crate::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

#[derive(Serialize)]
struct JsonReference {
    name: &'static str,
    url: &'static str,
}

#[derive(Serialize)]
struct JsonFinding<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    title: &'static str,
    remediation: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwe: Option<&'static str>,
    references: Vec<JsonReference>,
}

fn enrich(f: &Finding) -> JsonFinding<'_> {
    let meta = catalog::rule(&f.rule);
    JsonFinding {
        finding: f,
        title: meta.map_or("", |m| m.title.en),
        remediation: meta.map_or("", |m| m.remediation.en),
        cwe: meta.and_then(|m| m.cwe),
        references: meta
            .map(|m| m.references)
            .unwrap_or(&[])
            .iter()
            .map(|r: &Reference| JsonReference {
                name: r.name,
                url: r.url,
            })
            .collect(),
    }
}

#[derive(Serialize)]
struct Tool {
    name: &'static str,
    version: &'static str,
    vendor: &'static str,
    url: &'static str,
}

const TOOL: Tool = Tool {
    name: TOOL_NAME,
    version: VERSION,
    vendor: VENDOR,
    url: REPO_URL,
};

#[derive(Serialize)]
struct BySeverity {
    high: usize,
    medium: usize,
    low: usize,
    info: usize,
}

fn by_severity(findings: &[Finding]) -> BySeverity {
    let [h, m, l, i] = severity_counts(findings).map(|(_, n)| n);
    BySeverity {
        high: h,
        medium: m,
        low: l,
        info: i,
    }
}

fn seconds(s: f64) -> f64 {
    (s * 1000.0).round() / 1000.0
}

fn render<T: Serialize>(v: &T) -> String {
    let mut s = serde_json::to_string_pretty(v).expect("report serializes");
    s.push('\n');
    s
}

#[derive(Serialize)]
struct ScanSummary<'a> {
    files_scanned: usize,
    files_skipped: usize,
    files_ignored: usize,
    findings: usize,
    findings_suppressed: usize,
    /// `.gitignore` files were applied (inside a Git repository).
    gitignore_applied: bool,
    /// Configuration file in effect, relative to the root.
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<&'a str>,
    /// Findings suppressed by inline markers (see `suppressions`).
    findings_suppressed_in_code: usize,
    /// Baseline in effect and what it left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<JsonBaseline<'a>>,
    by_severity: BySeverity,
    /// Findings per context; only `production` counts for `--fail-on` by
    /// default.
    by_context: BTreeMap<&'static str, usize>,
    /// Findings per quantum status (vulnerable, weakened, safe, hybrid,
    /// unknown).
    by_quantum_status: BTreeMap<&'static str, usize>,
    /// Every algorithm the findings name, post-quantum and hybrid first.
    inventory: Vec<InventoryRow>,
    /// One entry per `--policy` profile; absent without it.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    policy: &'a [crate::policy::ProfileSummary],
    duration_seconds: f64,
}

/// Every context, with zero for those without findings, so the keys are
/// stable.
fn by_context(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    Context::ALL
        .iter()
        .map(|c| {
            let n = findings
                .iter()
                .filter(|f| f.context.unwrap_or(Context::Production) == *c)
                .count();
            (c.as_str(), n)
        })
        .collect()
}

#[derive(Serialize)]
struct ScanJson<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool,
    generated_at: &'a str,
    root: &'a str,
    summary: ScanSummary<'a>,
    findings: Vec<JsonFinding<'a>>,
    /// Inline markers: active, expired or rejected, with the findings the
    /// active ones suppressed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suppressions: Vec<JsonSuppression<'a>>,
    disclaimer: &'static str,
}

#[derive(Serialize)]
struct JsonBaseline<'a> {
    file: &'a str,
    /// Findings left out because the baseline accepts them.
    findings_known: usize,
    /// Baseline entries that no finding of this run matches.
    entries_not_reported: usize,
}

#[derive(Serialize)]
struct JsonSuppression<'a> {
    file: &'a str,
    line: usize,
    applies_to_line: usize,
    rules: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    until: Option<&'a str>,
    status: SuppressionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<&'a str>,
    findings: Vec<JsonFinding<'a>>,
}

fn suppression(s: &Suppression) -> JsonSuppression<'_> {
    JsonSuppression {
        file: &s.file,
        line: s.line,
        applies_to_line: s.target,
        rules: &s.rules,
        reason: s.reason.as_deref(),
        until: s.until.as_deref(),
        status: s.status,
        problem: s.problem.as_deref(),
        findings: s.findings.iter().map(enrich).collect(),
    }
}

/// `findings.json`.
pub fn scan(r: &ScanReport<'_>) -> String {
    render(&ScanJson {
        schema_version: SCHEMA_VERSION,
        kind: "scan",
        tool: TOOL,
        generated_at: &r.generated_at,
        root: r.root,
        summary: ScanSummary {
            files_scanned: r.files_scanned,
            files_skipped: r.files_skipped,
            files_ignored: r.files_ignored,
            findings: r.findings.len(),
            findings_suppressed: r.findings_ignored,
            gitignore_applied: r.gitignore == crate::scan::Gitignore::Applied,
            config: r.config,
            findings_suppressed_in_code: r.suppressions.iter().map(|s| s.findings.len()).sum(),
            baseline: r.baseline.map(|(file, a)| JsonBaseline {
                file,
                findings_known: a.known,
                entries_not_reported: a.not_reported,
            }),
            by_severity: by_severity(r.findings),
            by_context: by_context(r.findings),
            by_quantum_status: quantum_counts(r.findings),
            inventory: inventory(r.findings),
            policy: r.policy,
            duration_seconds: seconds(r.duration_secs),
        },
        findings: r.findings.iter().map(enrich).collect(),
        suppressions: r.suppressions.iter().map(suppression).collect(),
        disclaimer: DISCLAIMER,
    })
}

#[derive(Serialize)]
struct ReportInputJson<'a> {
    file: &'a str,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    root: Option<&'a str>,
    generated_at: &'a str,
    findings: usize,
    #[serde(skip_serializing_if = "is_zero")]
    endpoints: usize,
    #[serde(skip_serializing_if = "is_zero")]
    superseded_endpoints: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct ReportSkippedJson<'a> {
    file: &'a str,
    reason: &'a str,
}

#[derive(Serialize)]
struct ReportSummary {
    inputs: usize,
    endpoints: usize,
    reachable: usize,
    hybrid: usize,
    findings: usize,
    by_severity: BySeverity,
    by_quantum_status: BTreeMap<&'static str, usize>,
    inventory: Vec<InventoryRow>,
}

#[derive(Serialize)]
struct ReportJson<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool,
    generated_at: &'a str,
    inputs: Vec<ReportInputJson<'a>>,
    skipped: Vec<ReportSkippedJson<'a>>,
    summary: ReportSummary,
    endpoints: &'a [HostSummary],
    findings: Vec<JsonFinding<'a>>,
    disclaimer: &'static str,
}

/// `consolidated.json`: the merged inputs of `report`.
pub fn report(m: &crate::report::Merged) -> String {
    render(&ReportJson {
        schema_version: SCHEMA_VERSION,
        kind: "report",
        tool: TOOL,
        generated_at: &m.generated_at,
        inputs: m
            .inputs
            .iter()
            .map(|i| ReportInputJson {
                file: &i.file,
                kind: i.kind.as_str(),
                root: i.root.as_deref(),
                generated_at: &i.generated_at,
                findings: i.findings,
                endpoints: i.endpoints,
                superseded_endpoints: i.superseded_endpoints,
            })
            .collect(),
        skipped: m
            .skipped
            .iter()
            .map(|s| ReportSkippedJson {
                file: &s.file,
                reason: &s.reason,
            })
            .collect(),
        summary: ReportSummary {
            inputs: m.inputs.len(),
            endpoints: m.endpoints.len(),
            reachable: m.endpoints.iter().filter(|e| e.reachable()).count(),
            hybrid: m.endpoints.iter().filter(|e| e.hybrid).count(),
            findings: m.findings.len(),
            by_severity: by_severity(&m.findings),
            by_quantum_status: quantum_counts(&m.findings),
            inventory: inventory(&m.findings),
        },
        endpoints: &m.endpoints,
        findings: m.findings.iter().map(enrich).collect(),
        disclaimer: DISCLAIMER,
    })
}

#[derive(Serialize)]
struct TlsSummary {
    endpoints: usize,
    reachable: usize,
    hybrid: usize,
    by_severity: BySeverity,
    duration_seconds: f64,
}

#[derive(Serialize)]
struct TlsJson<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool,
    generated_at: &'a str,
    rounds: u32,
    offered_groups: &'a [&'a str],
    summary: TlsSummary,
    categories: &'a [CategoryRow],
    endpoints: &'a [HostSummary],
    measurements: &'a [Measurement],
    findings: Vec<JsonFinding<'a>>,
    disclaimer: &'static str,
}

/// `tls.json`.
pub fn tls(r: &TlsReport<'_>) -> String {
    render(&TlsJson {
        schema_version: SCHEMA_VERSION,
        kind: "tls",
        tool: TOOL,
        generated_at: &r.generated_at,
        rounds: r.rounds,
        offered_groups: r.offered_groups,
        summary: TlsSummary {
            endpoints: r.summaries.len(),
            reachable: r.summaries.iter().filter(|s| s.reachable()).count(),
            hybrid: r.summaries.iter().filter(|s| s.hybrid).count(),
            by_severity: by_severity(r.findings),
            duration_seconds: seconds(r.duration_secs),
        },
        categories: &r.categories,
        endpoints: r.summaries,
        measurements: r.measurements,
        findings: r.findings.iter().map(enrich).collect(),
        disclaimer: DISCLAIMER,
    })
}

#[derive(Serialize)]
struct SshSummary {
    endpoints: usize,
    reachable: usize,
    hybrid: usize,
    by_severity: BySeverity,
    duration_seconds: f64,
}

#[derive(Serialize)]
struct SshJson<'a> {
    schema_version: u32,
    kind: &'static str,
    tool: Tool,
    generated_at: &'a str,
    summary: SshSummary,
    endpoints: &'a [Observation],
    findings: Vec<JsonFinding<'a>>,
    disclaimer: &'static str,
}

/// `ssh.json`.
pub fn ssh(r: &SshReport<'_>) -> String {
    render(&SshJson {
        schema_version: SCHEMA_VERSION,
        kind: "ssh",
        tool: TOOL,
        generated_at: &r.generated_at,
        summary: SshSummary {
            endpoints: r.observations.len(),
            reachable: r.observations.iter().filter(|o| o.reachable()).count(),
            hybrid: r.observations.iter().filter(|o| o.hybrid).count(),
            by_severity: by_severity(r.findings),
            duration_seconds: seconds(r.duration_secs),
        },
        endpoints: r.observations,
        findings: r.findings.iter().map(enrich).collect(),
        disclaimer: DISCLAIMER,
    })
}
