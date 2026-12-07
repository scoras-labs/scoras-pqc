// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Stable finding fingerprints.
//!
//! A fingerprint says "this is the same finding as last time", so baselines
//! and diffs survive edits elsewhere in a file. It is the SHA-256 (aws-lc-rs)
//! of, in order:
//!
//! 1. the rule id;
//! 2. the location: the relative path for `scan`, `host:port` for `tls`;
//! 3. for `scan`, the evidence with every whitespace character removed;
//! 4. for `scan`, the occurrence index of that (rule, path, evidence) triple
//!    in the file, counted from the top.
//!
//! The line number is not part of it: moving code within a file, or editing
//! other lines, keeps the fingerprint. Editing the flagged text, renaming the
//! file or inserting an identical line above it changes it. Each field is
//! length-prefixed, so no two inputs share an encoding. The first 16 bytes
//! of the digest are printed as 32 lowercase hex characters.

use std::collections::HashMap;

use aws_lc_rs::digest::{Context, SHA256};

use crate::model::Finding;

/// Version of the scheme above. Bump it, and say so in the changelog, if the
/// inputs ever change: stored baselines would stop matching.
pub const SCHEME_VERSION: u32 = 1;

fn digest(fields: &[&[u8]]) -> String {
    let mut ctx = Context::new(&SHA256);
    for f in fields {
        ctx.update(&(f.len() as u64).to_be_bytes());
        ctx.update(f);
    }
    ctx.finish().as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn normalize(evidence: &str) -> String {
    evidence.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Fill `fingerprint` on every finding. The result does not depend on the
/// order of `findings`.
pub fn assign(findings: &mut [Finding]) {
    // Order occurrences of the same (rule, file, evidence) by line, so the
    // index is the same whatever order the scanner threads produced.
    let mut order: Vec<usize> = (0..findings.len()).collect();
    order.sort_by_key(|&i| findings[i].line);
    let mut seen: HashMap<(String, String, String), u64> = HashMap::new();
    for i in order {
        let f = &findings[i];
        let fp = match (&f.file, &f.host) {
            (Some(file), _) => {
                let norm = normalize(&f.evidence);
                let n = seen
                    .entry((f.rule.clone(), file.clone(), norm.clone()))
                    .or_insert(0);
                let index = *n;
                *n += 1;
                digest(&[
                    f.rule.as_bytes(),
                    file.as_bytes(),
                    norm.as_bytes(),
                    &index.to_be_bytes(),
                ])
            }
            (None, Some(host)) => {
                let port = f.port.unwrap_or(0).to_string();
                digest(&[f.rule.as_bytes(), host.as_bytes(), port.as_bytes()])
            }
            (None, None) => digest(&[f.rule.as_bytes(), normalize(&f.evidence).as_bytes()]),
        };
        findings[i].fingerprint = fp;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Severity};

    fn at(rule: &str, file: &str, line: usize, evidence: &str) -> Finding {
        let mut f = Finding::new(
            rule,
            Category::WeakAlgorithm,
            Severity::Medium,
            evidence.to_string(),
        );
        f.file = Some(file.into());
        f.line = Some(line);
        f
    }

    fn fps(mut v: Vec<Finding>) -> Vec<String> {
        assign(&mut v);
        v.into_iter().map(|f| f.fingerprint).collect()
    }

    #[test]
    fn known_answer() {
        // Guards the scheme: if this changes, stored baselines break.
        let got = fps(vec![at("weak-hash", "src/a.py", 7, "h = md5(x)")]);
        assert_eq!(got[0].len(), 32);
        // Computed independently with Python hashlib from the documented scheme.
        assert_eq!(got[0], "859cbced8ad5cf5538881c7364469670");
    }

    #[test]
    fn line_number_and_whitespace_do_not_matter() {
        let a = fps(vec![at("weak-hash", "src/a.py", 7, "h = md5(x)")]);
        let b = fps(vec![at("weak-hash", "src/a.py", 70, "h  =  md5( x )")]);
        assert_eq!(a, b);
    }

    #[test]
    fn rule_file_and_text_matter() {
        let base = fps(vec![at("weak-hash", "src/a.py", 7, "h = md5(x)")]);
        for other in [
            at("weak-cipher", "src/a.py", 7, "h = md5(x)"),
            at("weak-hash", "src/b.py", 7, "h = md5(x)"),
            at("weak-hash", "src/a.py", 7, "h = md5(y)"),
        ] {
            assert_ne!(base, fps(vec![other]));
        }
    }

    #[test]
    fn identical_lines_get_distinct_stable_fingerprints() {
        let v = vec![
            at("weak-hash", "src/a.py", 30, "h = md5(x)"),
            at("weak-hash", "src/a.py", 10, "h = md5(x)"),
        ];
        let got = fps(v.clone());
        assert_ne!(got[0], got[1]);
        // Input order does not matter; the topmost occurrence is index 0.
        let mut rev = v;
        rev.reverse();
        let got_rev = fps(rev);
        assert_eq!(got[0], got_rev[1]);
        assert_eq!(got[1], got_rev[0]);
        let first_alone = fps(vec![at("weak-hash", "src/a.py", 3, "h = md5(x)")]);
        assert_eq!(got[1], first_alone[0], "line 10 is the first occurrence");
    }

    #[test]
    fn tls_findings_use_host_and_port() {
        let mut f = Finding::new(
            "tls-no-hybrid-kex",
            Category::QuantumVulnerable,
            Severity::High,
            "negotiated X25519 (TLS 1.3)".into(),
        );
        f.host = Some("example.com".into());
        f.port = Some(443);
        let mut g = f.clone();
        g.evidence = "negotiated secp256r1 (TLS 1.2)".into();
        let a = fps(vec![f.clone()]);
        assert_eq!(
            a,
            fps(vec![g]),
            "evidence varies between runs; it is not part of it"
        );
        f.port = Some(8443);
        assert_ne!(a, fps(vec![f]));
    }
}
