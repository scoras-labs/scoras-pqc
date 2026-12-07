// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Baselines: the fingerprints of accepted findings, so that a scan reports
//! only what is new. A team can adopt the tool on an existing code base
//! without failing CI on the first day, and then work the baseline down.
//!
//! The file is JSON, written by `scan --write-baseline` and read by
//! `scan --baseline`. Matching uses only `fingerprint` (see
//! [`crate::fingerprint`]): moving code keeps a finding matched, changing the
//! flagged text makes it new. `rule`, `file` and `line` are there for the
//! people who review the file.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::Finding;
use crate::{TOOL_NAME, VERSION};

/// Format version of the baseline file.
pub const SCHEMA_VERSION: u32 = 1;
/// `kind` field of the baseline file.
pub const KIND: &str = "scoras-pqc-baseline";

/// A baseline file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub generated_at: String,
    pub entries: Vec<Entry>,
}

/// One accepted finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub fingerprint: String,
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// True for the text of a baseline file (its `kind` near the start): the
/// scanner does not read baselines, which name rules and would match them.
pub fn is_baseline(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(256)];
    let needle = format!("\"kind\": \"{KIND}\"");
    head.trim_ascii_start().starts_with(b"{")
        && head.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// What applying a baseline did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// Findings left out because the baseline has them.
    pub known: usize,
    /// Baseline entries that no current finding matches: no longer
    /// reported (fixed, removed, suppressed or changed).
    pub not_reported: usize,
}

impl Baseline {
    /// A baseline that accepts every finding given.
    pub fn from_findings(findings: &[Finding], generated_at: &str) -> Baseline {
        let mut seen = BTreeSet::new();
        let mut entries: Vec<Entry> = findings
            .iter()
            .filter(|f| !f.fingerprint.is_empty() && seen.insert(f.fingerprint.clone()))
            .map(|f| Entry {
                fingerprint: f.fingerprint.clone(),
                rule: f.rule.clone(),
                file: f.file.clone(),
                line: f.line,
            })
            .collect();
        entries.sort_by(|a, b| {
            (&a.file, a.line, &a.rule, &a.fingerprint).cmp(&(
                &b.file,
                b.line,
                &b.rule,
                &b.fingerprint,
            ))
        });
        Baseline {
            schema_version: SCHEMA_VERSION,
            kind: KIND.to_string(),
            tool: format!("{TOOL_NAME} {VERSION}"),
            generated_at: generated_at.to_string(),
            entries,
        }
    }

    /// The file's text.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("baseline serializes");
        s.push('\n');
        s
    }

    /// Parse and check a baseline file.
    pub fn parse(text: &str) -> Result<Baseline, String> {
        let b: Baseline = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if b.kind != KIND {
            return Err(format!("not a baseline file (kind is `{}`)", b.kind));
        }
        if b.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "baseline schema_version {} is not supported (this version reads {SCHEMA_VERSION})",
                b.schema_version
            ));
        }
        if let Some(e) = b.entries.iter().find(|e| {
            e.fingerprint.len() != 32 || !e.fingerprint.bytes().all(|c| c.is_ascii_hexdigit())
        }) {
            return Err(format!(
                "invalid fingerprint `{}` (expected 32 hex characters)",
                e.fingerprint
            ));
        }
        Ok(b)
    }

    /// Remove the findings the baseline accepts.
    pub fn apply(&self, findings: &mut Vec<Finding>) -> Applied {
        let accepted: BTreeSet<&str> = self
            .entries
            .iter()
            .map(|e| e.fingerprint.as_str())
            .collect();
        let current: BTreeSet<String> = findings.iter().map(|f| f.fingerprint.clone()).collect();
        let before = findings.len();
        findings.retain(|f| !accepted.contains(f.fingerprint.as_str()));
        Applied {
            known: before - findings.len(),
            not_reported: accepted.iter().filter(|fp| !current.contains(**fp)).count(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Severity};

    fn finding(fp: &str, file: &str, line: usize) -> Finding {
        let mut f = Finding::new(
            "weak-hash",
            Category::WeakAlgorithm,
            Severity::Medium,
            String::new(),
        );
        f.fingerprint = fp.to_string();
        f.file = Some(file.to_string());
        f.line = Some(line);
        f
    }

    const A: &str = "0123456789abcdef0123456789abcdef";
    const B: &str = "fedcba9876543210fedcba9876543210";
    const C: &str = "00000000000000000000000000000000";

    #[test]
    fn round_trip_and_order() {
        let b = Baseline::from_findings(
            &[
                finding(B, "z.py", 1),
                finding(A, "a.py", 9),
                finding(A, "a.py", 9),
            ],
            "2026-12-07T00:00:00Z",
        );
        let files: Vec<_> = b.entries.iter().map(|e| e.file.clone().unwrap()).collect();
        assert_eq!(files, ["a.py", "z.py"], "sorted, duplicates dropped");
        assert_eq!(Baseline::parse(&b.to_json()).unwrap(), b);
    }

    #[test]
    fn apply_leaves_out_known_findings() {
        let b = Baseline::from_findings(&[finding(A, "a.py", 1), finding(B, "b.py", 2)], "");
        let mut now = vec![finding(A, "a.py", 7), finding(C, "c.py", 3)];
        let applied = b.apply(&mut now);
        assert_eq!(
            applied,
            Applied {
                known: 1,
                not_reported: 1
            }
        );
        assert_eq!(now.len(), 1);
        assert_eq!(now[0].fingerprint, C);
    }

    #[test]
    fn baseline_files_are_recognized() {
        let text = Baseline::from_findings(&[finding(A, "a.py", 1)], "").to_json();
        assert!(is_baseline(text.as_bytes()));
        assert!(!is_baseline(b"{\"kind\": \"scan\"}"));
        assert!(!is_baseline(b"# \"kind\": \"scoras-pqc-baseline\"\n"));
    }

    #[test]
    fn invalid_files_are_errors() {
        let ok = Baseline::from_findings(&[finding(A, "a.py", 1)], "");
        let mut wrong_kind = ok.clone();
        wrong_kind.kind = "scan".into();
        let mut newer = ok.clone();
        newer.schema_version = 2;
        let mut bad_fp = ok.clone();
        bad_fp.entries[0].fingerprint = "xyz".into();
        for (b, want) in [
            (wrong_kind, "not a baseline"),
            (newer, "not supported"),
            (bad_fp, "invalid fingerprint"),
        ] {
            let e = Baseline::parse(&b.to_json()).unwrap_err();
            assert!(e.contains(want), "{e}");
        }
        assert!(Baseline::parse("{").is_err());
    }
}
