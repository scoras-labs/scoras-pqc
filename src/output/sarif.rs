// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! SARIF 2.1.0 for code scanning. One run; `tool.driver.rules` lists every
//! `scan` rule of the catalog, so `ruleIndex` is stable between runs.
//!
//! - Artifact URIs are relative to the repository root (`%SRCROOT%`), so a
//!   scan of a subdirectory still points at the right files.
//! - A finding without a line (a whole-file rule) points at line 1: code
//!   scanning needs a region.
//! - Suppressed findings are left out, as in `findings.json`.
//! - The finding fingerprint goes in `partialFingerprints`.

use serde_json::{Map, Value, json};

use super::{DISCLAIMER, ScanReport};
use crate::catalog::{self, RuleMeta};
use crate::model::{Detection, Finding, Severity};
use crate::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

/// The official SARIF 2.1.0 schema (OASIS Standard, errata 01).
pub const SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// `partialFingerprints` key of the finding fingerprint.
pub const FINGERPRINT_KEY: &str = "scorasPqcFingerprint/v1";

/// SARIF `level` for a severity.
pub fn level(s: Severity) -> &'static str {
    match s {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// `security-severity` for a rule's default severity, in the bands code
/// scanning uses (7.0 to 8.9 high, 4.0 to 6.9 medium, 0.1 to 3.9 low).
/// Informational rules (post-quantum signals) have none: they are not
/// security problems.
pub fn security_severity(s: Severity) -> Option<&'static str> {
    match s {
        Severity::High => Some("8.0"),
        Severity::Medium => Some("5.5"),
        Severity::Low => Some("3.0"),
        Severity::Info => None,
    }
}

fn problem_severity(s: Severity) -> &'static str {
    match s {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "recommendation",
    }
}

/// The `scan` rules, in catalog order (the `ruleIndex` order).
pub fn scan_rules() -> impl Iterator<Item = &'static RuleMeta> {
    catalog::RULES
        .iter()
        .filter(|r| r.detection != Detection::Network)
}

/// Link to the rule's section in docs/RULES.md.
pub fn help_uri(id: &str) -> String {
    format!("{REPO_URL}/blob/main/docs/RULES.md#{id}")
}

fn full_description(r: &RuleMeta) -> String {
    let mut s = format!("{}.", r.title.en.trim_end_matches('.'));
    if let Some(q) = r.quantum {
        s.push_str(&format!(" Quantum status: {}.", q.as_str()));
    }
    if let Some(c) = r.classical {
        s.push_str(&format!(" Classical status: {}.", c.as_str()));
    }
    if let Some(rep) = &r.replacement {
        s.push_str(&format!(" Replacement: {}", rep.en));
        if !rep.en.ends_with('.') {
            s.push('.');
        }
    }
    s
}

fn rule_descriptor(r: &RuleMeta) -> Value {
    let help = help_uri(r.id);
    let mut text = r.remediation.en.to_string();
    let mut markdown = format!("**Remediation.** {}", r.remediation.en);
    if !r.references.is_empty() {
        text.push_str("\n\nReferences:");
        markdown.push_str("\n\n**References**\n");
        for re in r.references {
            text.push_str(&format!("\n- {}: {}", re.name, re.url));
            markdown.push_str(&format!("\n- [{}]({})", re.name, re.url));
        }
    }
    text.push_str(&format!("\n\nRule documentation: {help}"));
    markdown.push_str(&format!("\n\n[Rule documentation]({help})"));

    let mut tags = Vec::new();
    if r.severity != Severity::Info {
        tags.push("security".to_string());
    }
    tags.push("cryptography".to_string());
    tags.push(r.category.as_str().to_string());
    if let Some(cwe) = r.cwe
        && let Some(n) = cwe.strip_prefix("CWE-")
    {
        tags.push(format!("external/cwe/cwe-{n}"));
    }
    let mut props = Map::new();
    props.insert("tags".into(), json!(tags));
    props.insert("precision".into(), json!(r.confidence.as_str()));
    props.insert(
        "problem.severity".into(),
        json!(problem_severity(r.severity)),
    );
    if let Some(s) = security_severity(r.severity) {
        props.insert("security-severity".into(), json!(s));
    }
    json!({
        "id": r.id,
        "shortDescription": { "text": r.title.en },
        "fullDescription": { "text": full_description(r) },
        "help": { "text": text, "markdown": markdown },
        "helpUri": help,
        "defaultConfiguration": { "level": level(r.severity) },
        "properties": props,
    })
}

fn result(f: &Finding, index: Option<usize>, prefix: &str, baseline: bool) -> Value {
    let meta = catalog::rule(&f.rule);
    let title = meta.map_or(f.rule.as_str(), |m| m.title.en);
    let file = f.file.as_deref().unwrap_or_default();
    let uri = if prefix.is_empty() {
        file.to_string()
    } else {
        format!("{prefix}/{file}")
    };
    let mut r = Map::new();
    r.insert("ruleId".into(), json!(f.rule));
    if let Some(i) = index {
        r.insert("ruleIndex".into(), json!(i));
    }
    r.insert("level".into(), json!(level(f.severity)));
    r.insert(
        "message".into(),
        json!({ "text": format!("{title}: {}", f.evidence) }),
    );
    r.insert(
        "locations".into(),
        json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": uri, "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": f.line.unwrap_or(1) },
            }
        }]),
    );
    if !f.fingerprint.is_empty() {
        r.insert(
            "partialFingerprints".into(),
            json!({ FINGERPRINT_KEY: f.fingerprint }),
        );
    }
    if baseline {
        r.insert("baselineState".into(), json!("new"));
    }
    let mut props = Map::new();
    props.insert("severity".into(), json!(f.severity.as_str()));
    props.insert("category".into(), json!(f.category.as_str()));
    props.insert("confidence".into(), json!(f.confidence.as_str()));
    if let Some(c) = f.context {
        props.insert("context".into(), json!(c.as_str()));
    }
    if let Some(q) = f.quantum_status {
        props.insert("quantum_status".into(), json!(q.as_str()));
    }
    if let Some(c) = f.classical_status {
        props.insert("classical_status".into(), json!(c.as_str()));
    }
    if let Some(u) = f.usage {
        props.insert("usage".into(), json!(u.as_str()));
    }
    if let Some(rep) = &f.replacement {
        props.insert("replacement".into(), json!(rep));
    }
    if let Some(c) = &f.certificate {
        props.insert("certificate".into(), json!(c));
    }
    if let Some(c) = &f.config {
        props.insert("config".into(), json!(c));
    }
    if f.line.is_none() {
        props.insert("whole_file".into(), json!(true));
    }
    r.insert("properties".into(), Value::Object(props));
    Value::Object(r)
}

/// The SARIF log for a scan. `path_in_repository` is the scan root relative
/// to the repository root (`/` separators, empty at the repository root or
/// outside a repository); it prefixes every artifact URI.
pub fn scan(r: &ScanReport<'_>, path_in_repository: &str) -> String {
    let rules: Vec<&RuleMeta> = scan_rules().collect();
    let prefix = path_in_repository.trim_matches('/');
    let results: Vec<Value> = r
        .findings
        .iter()
        .filter(|f| f.file.is_some())
        .map(|f| {
            let index = rules.iter().position(|m| m.id == f.rule);
            result(f, index, prefix, r.baseline.is_some())
        })
        .collect();
    let log = json!({
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "organization": VENDOR,
                    "version": VERSION,
                    "semanticVersion": VERSION,
                    "informationUri": REPO_URL,
                    "rules": rules.iter().map(|m| rule_descriptor(m)).collect::<Vec<_>>(),
                }
            },
            "invocations": [{ "executionSuccessful": true }],
            "results": results,
            "properties": { "disclaimer": DISCLAIMER },
        }]
    });
    let mut s = serde_json::to_string_pretty(&log).expect("SARIF serializes");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_and_security_severity_follow_the_bands() {
        assert_eq!(level(Severity::High), "error");
        assert_eq!(level(Severity::Info), "note");
        for (s, lo, hi) in [
            (Severity::High, 7.0, 8.9),
            (Severity::Medium, 4.0, 6.9),
            (Severity::Low, 0.1, 3.9),
        ] {
            let v: f64 = security_severity(s).unwrap().parse().unwrap();
            assert!((lo..=hi).contains(&v), "{s:?} {v}");
        }
        assert_eq!(security_severity(Severity::Info), None);
    }

    #[test]
    fn every_scan_rule_has_the_fields_code_scanning_needs() {
        let rules: Vec<&RuleMeta> = scan_rules().collect();
        assert!(!rules.is_empty());
        for m in rules {
            let d = rule_descriptor(m);
            for key in ["shortDescription", "fullDescription", "help"] {
                let text = d[key]["text"].as_str().unwrap();
                assert!(!text.is_empty(), "{}: {key}", m.id);
            }
            assert!(d["fullDescription"]["text"].as_str().unwrap().len() <= 1024);
            let tags = d["properties"]["tags"].as_array().unwrap();
            assert!(tags.len() <= 10, "{}: {} tags", m.id, tags.len());
        }
    }
}
