// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Policy profiles: the policy file, the evaluator and `--policy` end to end.

use std::path::PathBuf;
use std::process::{Command, Output};

use scoras_pqc::algorithms;
use scoras_pqc::i18n::Lang;
use scoras_pqc::model::{Category, CryptoAsset, Finding, Primitive, QuantumStatus, Severity};
use scoras_pqc::policy::{self, PolicyStatus, Profile};
use serde_json::Value;

fn finding(algorithm: Option<&str>, primitive: Primitive) -> Finding {
    let mut f = Finding::new(
        "rsa",
        Category::QuantumVulnerable,
        Severity::High,
        String::new(),
    );
    f.asset = algorithm.map(|a| CryptoAsset {
        primitive,
        algorithm: Some(a.to_string()),
        parameter: None,
    });
    f
}

fn status(f: &Finding, p: Profile, today: &str) -> Option<(PolicyStatus, String)> {
    policy::evaluate(f, p, today).map(|r| (r.status, r.date))
}

#[test]
fn policy_file_is_valid_and_sourced() {
    let p = policy::load(policy::SOURCE).expect("built-in policy loads");
    for profile in Profile::ALL {
        assert!(
            p.profiles.contains_key(profile.as_str()),
            "{} has no [profiles] entry",
            profile.as_str()
        );
    }
    for r in &p.rules {
        assert!(p.sources.contains_key(&r.source), "unknown source");
        for a in &r.algorithms {
            let found = algorithms::catalog()
                .algorithms
                .iter()
                .find(|c| &c.name == a)
                .unwrap_or_else(|| panic!("{a} is not in the algorithm catalog"));
            assert_eq!(found.quantum, Some(QuantumStatus::Vulnerable));
        }
    }
}

#[test]
fn nist_dates_agree_with_the_catalog_deadline() {
    let p = policy::policy();
    let d = &algorithms::catalog().deadlines["ir8547"];
    let rule = p
        .rules
        .iter()
        .find(|r| r.profile == "nist-ir-8547")
        .unwrap();
    assert_eq!(
        rule.deprecated_from,
        format!("{}-01-01", d.deprecated_after + 1)
    );
    assert_eq!(
        rule.disallowed_from,
        format!("{}-01-01", d.disallowed_after + 1)
    );
}

#[test]
fn a_rule_with_a_bad_date_order_or_name_is_refused() {
    let bad_order = policy::SOURCE.replace(
        "deprecated_from = \"2031-01-01\"",
        "deprecated_from = \"2037-01-01\"",
    );
    assert!(policy::load(&bad_order).is_err());
    let bad_date = policy::SOURCE.replace("2027-01-01", "2027-1-1");
    assert!(policy::load(&bad_date).is_err());
    let unknown = policy::SOURCE.replace("\"EdDSA\"]", "\"NoSuchAlgorithm\"]");
    assert!(policy::load(&unknown).is_err());
    let no_source = policy::SOURCE.replace("source = \"ir8547\"", "source = \"nowhere\"");
    assert!(policy::load(&no_source).is_err());
}

#[test]
fn nist_profile_by_date() {
    let rsa = finding(Some("RSA"), Primitive::KeyEstablishment);
    let at = |d| status(&rsa, Profile::NistIr8547, d).unwrap();
    assert_eq!(
        at("2026-12-09"),
        (PolicyStatus::Allowed, "2031-01-01".into())
    );
    assert_eq!(at("2030-12-31").0, PolicyStatus::Allowed);
    assert_eq!(
        at("2031-01-01"),
        (PolicyStatus::Deprecated, "2031-01-01".into())
    );
    assert_eq!(at("2035-12-31").0, PolicyStatus::Deprecated);
    assert_eq!(
        at("2036-01-01"),
        (PolicyStatus::Disallowed, "2036-01-01".into())
    );
}

#[test]
fn cnsa_profile_by_date() {
    let ecdh = finding(Some("ECDH"), Primitive::KeyEstablishment);
    let at = |d| status(&ecdh, Profile::Cnsa20, d).unwrap();
    assert_eq!(at("2026-12-31").0, PolicyStatus::Allowed);
    assert_eq!(
        at("2027-01-01"),
        (PolicyStatus::Deprecated, "2027-01-01".into())
    );
    assert_eq!(at("2031-12-30").0, PolicyStatus::Deprecated);
    assert_eq!(
        at("2031-12-31"),
        (PolicyStatus::Disallowed, "2031-12-31".into())
    );
}

#[test]
fn every_deadline_algorithm_is_covered_by_the_dated_profiles() {
    for a in &algorithms::catalog().algorithms {
        if a.deadline.is_none() {
            continue;
        }
        let f = finding(Some(&a.name), a.primitive);
        for p in [Profile::NistIr8547, Profile::Cnsa20] {
            assert!(
                policy::evaluate(&f, p, "2026-12-09").is_some(),
                "{} is not evaluated under {}",
                a.name,
                p.as_str()
            );
        }
    }
}

#[test]
fn nothing_is_evaluated_without_a_rule() {
    for (alg, prim) in [
        ("ML-KEM", Primitive::KeyEstablishment),
        ("ML-DSA", Primitive::Signature),
        ("AES", Primitive::Cipher),
    ] {
        let f = finding(Some(alg), prim);
        for p in Profile::ALL {
            assert!(policy::evaluate(&f, p, "2040-01-01").is_none(), "{alg}");
        }
    }
    let unnamed = finding(None, Primitive::KeyEstablishment);
    assert!(policy::evaluate(&unnamed, Profile::NistIr8547, "2040-01-01").is_none());
    // br-gov has no dates, so even RSA is not evaluated.
    let rsa = finding(Some("RSA"), Primitive::Signature);
    assert!(policy::evaluate(&rsa, Profile::BrGov, "2040-01-01").is_none());
}

#[test]
fn apply_sets_results_and_counts_per_profile() {
    let mut v = vec![
        finding(Some("RSA"), Primitive::Signature),
        finding(Some("ML-KEM"), Primitive::KeyEstablishment),
        finding(None, Primitive::Signature),
    ];
    let s = policy::apply(&mut v, &[Profile::NistIr8547, Profile::BrGov], "2032-06-01");
    assert_eq!(v[0].policy.len(), 1);
    assert_eq!(v[0].policy[0].profile, "nist-ir-8547");
    assert_eq!(v[0].policy[0].status, PolicyStatus::Deprecated);
    assert_eq!(v[0].policy[0].source, "NIST IR 8547");
    assert!(v[1].policy.is_empty() && v[2].policy.is_empty());
    assert_eq!(s.len(), 2);
    assert_eq!(
        (s[0].evaluated, s[0].deprecated, s[0].not_evaluated),
        (1, 1, 2)
    );
    assert_eq!(s[0].as_of, "2032-06-01");
    assert_eq!(
        (s[1].profile.as_str(), s[1].evaluated, s[1].not_evaluated),
        ("br-gov", 0, 3)
    );
}

#[test]
fn statements_never_claim_conformance() {
    let rsa = finding(Some("RSA"), Primitive::Signature);
    let r = policy::evaluate(&rsa, Profile::Cnsa20, "2032-01-01").unwrap();
    assert_eq!(
        policy::statement("RSA", &r, "2032-01-01", Lang::En),
        "RSA does not meet profile cnsa-2.0 as of 2031-12-31 according to NSA CNSA 2.0 FAQ"
    );
    let ok = policy::evaluate(&rsa, Profile::NistIr8547, "2026-12-09").unwrap();
    let text = policy::statement("RSA", &ok, "2026-12-09", Lang::En).to_lowercase();
    assert!(text.contains("not a statement of conformance"), "{text}");
    assert!(!text.contains("compliant") && !text.contains("certified"));
}

struct Run {
    dir: PathBuf,
}

impl Run {
    fn new(name: &str) -> Run {
        let dir =
            std::env::temp_dir().join(format!("scoras-pqc-policy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/crypto.py"),
            "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nh = hashlib.md5(data).hexdigest()\n",
        )
        .unwrap();
        Run { dir }
    }

    fn scan(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(&self.dir)
            .arg("--out")
            .arg(self.dir.join("out"))
            .args(["--format", "md,json"])
            .args(extra)
            .env("LANG", "C")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .output()
            .unwrap()
    }

    fn json(&self) -> Value {
        let t = std::fs::read_to_string(self.dir.join("out/findings.json")).unwrap();
        serde_json::from_str(&t).unwrap()
    }

    fn md(&self) -> String {
        std::fs::read_to_string(self.dir.join("out/report.md")).unwrap()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn without_policy_the_json_has_no_policy_fields() {
    let r = Run::new("none");
    assert!(r.scan(&[]).status.success());
    let j = r.json();
    assert_eq!(j["schema_version"], 1);
    assert!(j["summary"].get("policy").is_none());
    assert!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f.get("policy").is_none())
    );
}

#[test]
fn scan_with_policy_adds_results_and_a_summary() {
    let r = Run::new("scan");
    let o = r.scan(&[
        "--policy",
        "nist-ir-8547,cnsa-2.0,br-gov",
        "--policy-date",
        "2032-01-01",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let j = r.json();
    assert_eq!(j["schema_version"], 1);
    let findings = j["findings"].as_array().unwrap();
    let rsa = findings
        .iter()
        .find(|f| f["asset"]["algorithm"] == "RSA")
        .expect("an RSA finding");
    let by: std::collections::BTreeMap<_, _> = rsa["policy"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["profile"].as_str().unwrap(), p))
        .collect();
    assert_eq!(by["nist-ir-8547"]["status"], "deprecated");
    assert_eq!(by["nist-ir-8547"]["date"], "2031-01-01");
    assert_eq!(by["nist-ir-8547"]["source"], "NIST IR 8547");
    assert_eq!(by["cnsa-2.0"]["status"], "disallowed");
    assert!(!by.contains_key("br-gov"));
    let md5 = findings
        .iter()
        .find(|f| f["rule"] == "weak-hash")
        .expect("a weak-hash finding");
    assert!(md5.get("policy").is_none());
    let sum = j["summary"]["policy"].as_array().unwrap();
    assert_eq!(sum.len(), 3);
    assert_eq!(sum[0]["profile"], "nist-ir-8547");
    assert_eq!(sum[0]["as_of"], "2032-01-01");
    assert_eq!(sum[0]["deprecated"], 1);
    assert_eq!(sum[2]["profile"], "br-gov");
    assert_eq!(sum[2]["evaluated"], 0);
    let md = r.md();
    assert!(md.contains(
        "RSA does not meet profile cnsa-2.0 as of 2031-12-31 according to NSA CNSA 2.0 FAQ"
    ));
    assert!(md.contains("br-gov"));
}

#[test]
fn an_unknown_profile_or_a_date_without_policy_is_a_usage_error() {
    let r = Run::new("bad");
    assert_eq!(r.scan(&["--policy", "iso-27001"]).status.code(), Some(3));
    assert_eq!(
        r.scan(&["--policy-date", "2032-01-01"]).status.code(),
        Some(3)
    );
    assert_eq!(
        r.scan(&["--policy", "cnsa-2.0", "--policy-date", "next-year"])
            .status
            .code(),
        Some(3)
    );
}
