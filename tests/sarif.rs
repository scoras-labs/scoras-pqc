// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scan --format sarif` end to end: the structure code scanning needs, and
//! validation against the official SARIF 2.1.0 schema.
//!
//! The official schema is not in this repository: `scripts/fetch-schemas.sh`
//! downloads it (checksum pinned) into `target/official-schemas`, or into
//! `SCORAS_PQC_SCHEMAS_DIR`. Without it the schema test is skipped with a
//! notice, unless `SCORAS_PQC_REQUIRE_SCHEMAS` is set, as in CI.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const SECRET: &str = "q81JmVb20pLx7Rk4TsWz";

struct Tree {
    /// Directory that holds the tree (and `.git` when it is a repository).
    top: PathBuf,
    /// Scan root.
    root: PathBuf,
}

impl Tree {
    /// A tree at `<top>/<sub>`; `git` makes `<top>` a repository.
    fn new(name: &str, sub: &str, git: bool) -> Tree {
        let top =
            std::env::temp_dir().join(format!("scoras-pqc-sarif-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let root = if sub.is_empty() {
            top.clone()
        } else {
            top.join(sub)
        };
        if git {
            std::fs::create_dir_all(top.join(".git")).unwrap();
        }
        // Built at run time so this source file holds no marker itself.
        let mark = format!("{}-pqc: ignore[weak-hash]", "scoras");
        let files: &[(&str, String)] = &[
            (
                "src/app.py",
                format!(
                    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\
                     cipher = AES.new(k, AES.MODE_ECB)\n\
                     API_KEY = \"{SECRET}\"\n\
                     h = hashlib.md5(x).hexdigest()  # {mark} reason=\"interop, tracked\"\n"
                ),
            ),
            (
                "src/pq.py",
                "# Quantum-safe channel using ML-KEM\nkey = os.urandom(32)\ncipher = AES.new(key, AES.MODE_GCM)\n"
                    .into(),
            ),
            (
                "conf/nginx.conf",
                "ssl_ecdh_curve X25519MLKEM768:X25519;\n".into(),
            ),
        ];
        for (rel, body) in files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        Tree { top, root }
    }

    fn out(&self) -> PathBuf {
        self.top.with_extension("out")
    }

    fn scan(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(&self.root)
            .arg("--out")
            .arg(self.out())
            .args(["--format", "json,sarif", "-q"])
            .args(extra)
            .env("LANG", "C")
            .output()
            .unwrap()
    }

    fn read(&self, name: &str) -> (String, Value) {
        let text = std::fs::read_to_string(self.out().join(name)).unwrap();
        let v = serde_json::from_str(&text).unwrap();
        (text, v)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.top);
        let _ = std::fs::remove_dir_all(self.out());
    }
}

fn results(sarif: &Value) -> &Vec<Value> {
    sarif["runs"][0]["results"].as_array().unwrap()
}

fn uri(result: &Value) -> &str {
    result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap()
}

#[test]
fn sarif_has_what_code_scanning_needs() {
    let t = Tree::new("structure", "", false);
    let o = t.scan(&[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let (text, sarif) = t.read("findings.sarif");
    let (_, json) = t.read("findings.json");
    assert!(!text.contains(SECRET), "secret value in the SARIF log");
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "Scoras PQC");
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        run["properties"]["disclaimer"]
            .as_str()
            .unwrap()
            .contains("not a certification")
    );
    let rules = driver["rules"].as_array().unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
    let unique: BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "duplicate rule ids");
    for r in rules {
        let id = r["id"].as_str().unwrap();
        for key in ["shortDescription", "fullDescription", "help"] {
            assert!(!r[key]["text"].as_str().unwrap().is_empty(), "{id}: {key}");
        }
        assert!(
            r["helpUri"]
                .as_str()
                .unwrap()
                .ends_with(&format!("docs/RULES.md#{id}")),
            "{id}"
        );
    }

    let found = results(&sarif);
    let findings = json["findings"].as_array().unwrap();
    assert_eq!(
        found.len(),
        findings.len(),
        "one result per reported finding"
    );
    for r in found {
        let id = r["ruleId"].as_str().unwrap();
        let i = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(ids[i], id, "ruleIndex points at the rule");
        assert!(["error", "warning", "note"].contains(&r["level"].as_str().unwrap()));
        let u = uri(r);
        assert!(
            !u.starts_with('/') && !u.contains("..") && !u.contains('\\'),
            "{u}"
        );
        assert!(
            r["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap()
                >= 1
        );
    }
    // Outside a repository the URIs are relative to the scan root.
    assert!(found.iter().any(|r| uri(r) == "src/app.py"));
    // The fingerprints are the findings' fingerprints.
    let sarif_fps: BTreeSet<&str> = found
        .iter()
        .map(|r| {
            r["partialFingerprints"]["scorasPqcFingerprint/v1"]
                .as_str()
                .unwrap()
        })
        .collect();
    let json_fps: BTreeSet<&str> = findings
        .iter()
        .map(|f| f["fingerprint"].as_str().unwrap())
        .collect();
    assert_eq!(sarif_fps, json_fps);
    // An inline suppression leaves the finding out, as in findings.json.
    assert!(!found.iter().any(|r| r["ruleId"] == "weak-hash"));
    // A whole-file finding points at line 1 and says so.
    let whole = found
        .iter()
        .find(|r| r["ruleId"] == "fake-pqc")
        .expect("fake-pqc result");
    assert_eq!(
        whole["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );
    assert_eq!(whole["properties"]["whole_file"], true);
    // The secret is reported, redacted.
    assert!(found.iter().any(|r| r["ruleId"] == "hardcoded-secret"));
}

#[test]
fn uris_are_relative_to_the_repository_root() {
    let t = Tree::new("repo", "services/api", true);
    assert_eq!(t.scan(&[]).status.code(), Some(0));
    let (_, sarif) = t.read("findings.sarif");
    let uris: BTreeSet<&str> = results(&sarif).iter().map(uri).collect();
    assert!(uris.contains("services/api/src/app.py"), "{uris:?}");
    assert!(
        uris.iter().all(|u| u.starts_with("services/api/")),
        "{uris:?}"
    );
}

#[test]
fn baseline_marks_results_as_new() {
    let t = Tree::new("baseline", "", false);
    let base = t.top.with_extension("baseline.json");
    let base_arg = base.to_str().unwrap();
    assert_eq!(
        t.scan(&["--write-baseline", base_arg]).status.code(),
        Some(0)
    );
    std::fs::write(t.root.join("src/new.py"), "k = RSA.generate(1024)\n").unwrap();
    assert_eq!(t.scan(&["--baseline", base_arg]).status.code(), Some(0));
    let _ = std::fs::remove_file(&base);
    let (_, sarif) = t.read("findings.sarif");
    let found = results(&sarif);
    assert!(!found.is_empty());
    for r in found {
        assert_eq!(uri(r), "src/new.py");
        assert_eq!(r["baselineState"], "new");
    }
}

#[test]
fn sarif_is_scan_only() {
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .args(["tls", "example.com", "--format", "sarif"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("only for `scan`"));
}

/// Directory of the official schemas downloaded by scripts/fetch-schemas.sh.
fn official_schemas() -> PathBuf {
    std::env::var_os("SCORAS_PQC_SCHEMAS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target/official-schemas"))
}

#[test]
fn sarif_matches_the_official_schema() {
    let path = official_schemas().join("sarif-schema-2.1.0.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        assert!(
            std::env::var_os("SCORAS_PQC_REQUIRE_SCHEMAS").is_none(),
            "{} is missing: run scripts/fetch-schemas.sh",
            path.display()
        );
        eprintln!(
            "skipped: {} not found (run scripts/fetch-schemas.sh)",
            path.display()
        );
        return;
    };
    let schema: Value = serde_json::from_str(&text).unwrap();
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&schema)
        .expect("official SARIF schema compiles");
    let check = |sarif: &Value, what: &str| {
        let errors: Vec<String> = validator
            .iter_errors(sarif)
            .map(|e| format!("  {} at `{}`", e, e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{what}:\n{}", errors.join("\n"));
    };
    let t = Tree::new("schema", "app", true);
    let base = t.top.with_extension("schema-baseline.json");
    let base_arg = base.to_str().unwrap();
    assert_eq!(
        t.scan(&["--write-baseline", base_arg]).status.code(),
        Some(0)
    );
    check(
        &t.read("findings.sarif").1,
        "scan of a repository subdirectory",
    );
    std::fs::write(t.root.join("src/new.py"), "k = RSA.generate(1024)\n").unwrap();
    assert_eq!(t.scan(&["--baseline", base_arg]).status.code(), Some(0));
    let _ = std::fs::remove_file(&base);
    check(&t.read("findings.sarif").1, "scan with a baseline");
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo-app");
    let out = t.top.with_extension("demo");
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("scan")
        .arg("--root")
        .arg(&demo)
        .arg("--out")
        .arg(&out)
        .args(["--format", "sarif", "-q"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let demo_sarif: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("findings.sarif")).unwrap())
            .unwrap();
    let _ = std::fs::remove_dir_all(&out);
    check(&demo_sarif, "scan of the demo project");
    // Keys and certificates parsed from files and from configuration.
    for rule in ["classical-certificate", "classical-public-key"] {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rules")
            .join(rule);
        let out = t.top.with_extension(rule);
        let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(&dir)
            .arg("--out")
            .arg(&out)
            .args(["--format", "sarif", "-q"])
            .output()
            .unwrap();
        assert!(matches!(o.status.code(), Some(0 | 1)), "{o:?}");
        let sarif: Value =
            serde_json::from_str(&std::fs::read_to_string(out.join("findings.sarif")).unwrap())
                .unwrap();
        let _ = std::fs::remove_dir_all(&out);
        assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
        check(&sarif, rule);
    }
    // The `cert` command, on the same fixtures.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules");
    let out = t.top.with_extension("cert");
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("cert")
        .arg(fixtures.join("classical-certificate/positive.yaml"))
        .arg(fixtures.join("classical-public-key/positive.jwks"))
        .arg("--out")
        .arg(&out)
        .args(["--format", "sarif", "-q"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let sarif: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("findings.sarif")).unwrap())
            .unwrap();
    let _ = std::fs::remove_dir_all(&out);
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 3);
    check(&sarif, "cert");
    let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/reports/findings.sarif");
    let sample: Value = serde_json::from_str(&std::fs::read_to_string(sample).unwrap()).unwrap();
    check(&sample, "examples/reports/findings.sarif");
    // The schema check is not vacuous.
    let mut broken = demo_sarif.clone();
    broken["runs"][0]["results"][0]["level"] = "critical".into();
    assert!(validator.iter_errors(&broken).next().is_some());
}
