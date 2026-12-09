// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Every static detection rule ships with at least one positive and two
//! negative fixtures (AGENTS.md). Layout:
//! `tests/fixtures/rules/<rule-id>/positive*.<ext>` must produce at least one
//! finding of that rule; `negative*.<ext>` must produce none; `info*.<ext>`
//! (optional) must produce findings of that rule at info severity only, for
//! uses that are inventory rather than a problem (a weak hash used as a
//! checksum). TLS rules are covered end to end in `tls_local.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use scoras_pqc::catalog::RULES;
use scoras_pqc::model::{Category, Severity};
use scoras_pqc::scan::{self, ScanOptions, walk};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Rules produced by the live `tls` probe rather than by `scan`.
const LIVE_RULES: &[&str] = &[
    "tls-no-hybrid-kex",
    "tls-hybrid-kex",
    "tls-certificate-expiring",
    "tls-unreachable",
    "ssh-no-hybrid-kex",
    "ssh-hybrid-kex",
    "ssh-unreachable",
];

fn static_rules() -> Vec<&'static str> {
    RULES
        .iter()
        .map(|r| r.id)
        .filter(|id| !LIVE_RULES.contains(id))
        .collect()
}

#[test]
fn every_static_rule_has_positive_and_negative_fixtures() {
    for id in static_rules() {
        let dir = fixtures().join("rules").join(id);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap_or_else(|_| panic!("missing fixture directory for rule `{id}`"))
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|n| n.starts_with("positive")),
            "rule `{id}` has no positive fixture"
        );
        let negatives = names.iter().filter(|n| n.starts_with("negative")).count();
        assert!(
            negatives >= 2,
            "rule `{id}` has {negatives} negative fixture(s); it needs at least two"
        );
        for n in &names {
            assert!(
                n.starts_with("positive") || n.starts_with("negative") || n.starts_with("info"),
                "unexpected fixture name {id}/{n}"
            );
            assert!(
                walk::classify(&dir.join(n)).is_some(),
                "{id}/{n} has an extension the scanner does not read, so it tests nothing"
            );
        }
    }
}

#[test]
fn fixtures_fire_exactly_as_labelled() {
    let mut failures = Vec::new();
    for id in static_rules() {
        let dir = fixtures().join("rules").join(id);
        let result = scan::scan(&dir, &ScanOptions::default()).expect("fixture scan");
        let mut by_file: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        let mut severities: BTreeMap<String, Vec<Severity>> = BTreeMap::new();
        for f in &result.findings {
            let file = f.file.clone().unwrap_or_default();
            if f.rule == id {
                severities.entry(file.clone()).or_default().push(f.severity);
            }
            by_file.entry(file).or_default().push(f.rule.as_str());
        }
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            let rules = by_file.get(&name).cloned().unwrap_or_default();
            let fired = rules.contains(&id);
            if name.starts_with("positive") && !fired {
                failures.push(format!("{id}/{name}: expected `{id}`, got {rules:?}"));
            }
            if name.starts_with("negative") && fired {
                failures.push(format!("{id}/{name}: `{id}` must not fire"));
            }
            if name.starts_with("info") {
                let sev = severities.get(&name).cloned().unwrap_or_default();
                if sev.is_empty() || sev.iter().any(|s| *s != Severity::Info) {
                    failures.push(format!(
                        "{id}/{name}: expected `{id}` at info only, got {sev:?}"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn secret_in_a_test_path_is_low_and_elsewhere_high() {
    let root = fixtures().join("secret-in-test");
    let result = scan::scan(&root, &ScanOptions::default()).unwrap();
    let find = |file: &str| {
        result
            .findings
            .iter()
            .find(|f| f.file.as_deref() == Some(file))
            .unwrap_or_else(|| panic!("no finding in {file}"))
    };
    let t = find("tests/test_client.py");
    assert_eq!(
        (t.category, t.severity),
        (Category::SecretInTest, Severity::Low)
    );
    let s = find("src/client.py");
    assert_eq!((s.category, s.severity), (Category::Secret, Severity::High));
    for f in &result.findings {
        assert!(
            !f.evidence.contains("q81JmVb20pLx7Rk4TsWz"),
            "secret leaked: {}",
            f.evidence
        );
    }
}
