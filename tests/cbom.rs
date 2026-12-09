// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scan --format cbom` end to end: the CycloneDX CBOM (docs/CBOM.md), and
//! validation against the official CycloneDX 1.6 and 1.7 schemas.
//!
//! The official schemas are not in this repository:
//! `scripts/fetch-schemas.sh` downloads them (checksums pinned) into
//! `target/official-schemas`, or into `SCORAS_PQC_SCHEMAS_DIR`. Without them
//! the schema test is skipped with a notice, unless
//! `SCORAS_PQC_REQUIRE_SCHEMAS` is set, as in CI.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const SECRET: &str = "q81JmVb20pLx7Rk4TsWz";

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new(name: &str) -> Tree {
        let root =
            std::env::temp_dir().join(format!("scoras-pqc-cbom-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let files: &[(&str, String)] = &[
            (
                "src/legacy.py",
                [
                    "from Crypto.Cipher import PKCS1_OAEP",
                    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                    "h = hashlib.md5(password.encode()).hexdigest()",
                    "cipher = AES.new(k, AES.MODE_ECB)",
                    &format!("API_KEY = \"{SECRET}\""),
                    "IV = \"000102030405060708090a0b0c0d0e0f\"",
                ]
                .join("\n"),
            ),
            (
                "src/pq.py",
                [
                    "kem = oqs.KeyEncapsulation('ML-KEM-768')",
                    "ct, ss = kem.encap_secret(pk)",
                    "sig = oqs.Signature('ML-DSA-65').sign(msg)",
                ]
                .join("\n"),
            ),
            (
                "conf/nginx.conf",
                "ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519;\n".into(),
            ),
            (
                "conf/old.conf",
                "ssl_ecdh_curve X25519:prime256v1;\n".into(),
            ),
            (
                "conf/tls.yaml",
                "tls_key: |\n  -----BEGIN RSA PRIVATE KEY-----\n".into(),
            ),
        ];
        for (rel, body) in files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        Tree { root }
    }

    fn out(&self) -> PathBuf {
        self.root.with_extension("out")
    }

    fn scan(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(&self.root)
            .arg("--out")
            .arg(self.out())
            .args(["--format", "json,cbom", "-q"])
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
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(self.out());
    }
}

fn components(bom: &Value) -> &Vec<Value> {
    bom["components"].as_array().unwrap()
}

fn find<'a>(bom: &'a Value, name: &str) -> &'a Value {
    components(bom)
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no component `{name}` in {bom:#}"))
}

fn algorithm<'a>(c: &'a Value, key: &str) -> &'a Value {
    &c["cryptoProperties"]["algorithmProperties"][key]
}

fn has_key(v: &Value, key: &str) -> bool {
    match v {
        Value::Object(m) => m.contains_key(key) || m.values().any(|x| has_key(x, key)),
        Value::Array(a) => a.iter().any(|x| has_key(x, key)),
        _ => false,
    }
}

#[test]
fn cbom_lists_the_assets() {
    let t = Tree::new("assets");
    let o = t.scan(&[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let (text, bom) = t.read("cbom.cdx.json");
    let (_, json) = t.read("findings.json");
    assert!(!text.contains(SECRET), "secret value in the CBOM");
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    assert!(
        bom["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:")
    );
    assert_eq!(
        bom["metadata"]["tools"]["components"][0]["name"],
        "Scoras PQC"
    );
    assert!(
        bom.get("vulnerabilities").is_none(),
        "an inventory, not a list of problems"
    );
    let refs: Vec<&str> = components(&bom)
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    assert_eq!(
        refs.iter().collect::<BTreeSet<_>>().len(),
        refs.len(),
        "unique bom-ref"
    );
    for c in components(&bom) {
        assert_eq!(c["type"], "cryptographic-asset");
        for o in c["evidence"]["occurrences"].as_array().unwrap() {
            let loc = o["location"].as_str().unwrap();
            assert!(!loc.starts_with('/') && !loc.contains(".."), "{loc}");
        }
    }

    // Post-quantum and hybrid assets are components like any other.
    let kem = find(&bom, "ML-KEM-768");
    assert_eq!(algorithm(kem, "primitive"), "kem");
    assert_eq!(algorithm(kem, "parameterSetIdentifier"), "768");
    assert_eq!(algorithm(kem, "nistQuantumSecurityLevel"), 3);
    assert_eq!(
        algorithm(find(&bom, "ML-DSA-65"), "nistQuantumSecurityLevel"),
        3
    );
    let hybrid = find(&bom, "X25519MLKEM768");
    assert_eq!(algorithm(hybrid, "primitive"), "kem");
    // Classic and weak assets.
    assert_eq!(algorithm(find(&bom, "RSA"), "nistQuantumSecurityLevel"), 0);
    assert_eq!(algorithm(find(&bom, "MD5"), "primitive"), "hash");
    assert_eq!(algorithm(find(&bom, "ECB"), "mode"), "ecb");
    assert_eq!(algorithm(find(&bom, "X25519"), "curve"), "other/Curve25519");
    let tls = find(&bom, "TLS 1.0");
    assert_eq!(tls["cryptoProperties"]["protocolProperties"]["type"], "tls");
    assert_eq!(
        tls["cryptoProperties"]["protocolProperties"]["version"],
        "1.0"
    );
    // Related material, one component per finding.
    let key = find(&bom, "private key");
    let rcm = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
    assert_eq!(rcm["type"], "private-key");
    assert_eq!(rcm["format"], "PEM");
    let iv = find(&bom, "initialization vector");
    assert_eq!(
        iv["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"],
        "initialization-vector"
    );
    // Credentials and randomness are not cryptographic assets.
    let findings = json["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["rule"] == "hardcoded-secret"));
    let rules: BTreeSet<String> = components(&bom)
        .iter()
        .flat_map(|c| c["properties"].as_array().unwrap())
        .filter(|p| p["name"] == "scoras-pqc:rules")
        .flat_map(|p| {
            p["value"]
                .as_str()
                .unwrap()
                .split(',')
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(!rules.contains("hardcoded-secret"), "{rules:?}");
    // Every occurrence is a finding of the report.
    let lines: BTreeSet<(String, u64)> = findings
        .iter()
        .filter(|f| f["line"].is_u64())
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
            )
        })
        .collect();
    for c in components(&bom) {
        for o in c["evidence"]["occurrences"].as_array().unwrap() {
            let at = (
                o["location"].as_str().unwrap().to_string(),
                o["line"].as_u64().unwrap(),
            );
            assert!(lines.contains(&at), "{at:?} is not a finding");
        }
    }
}

#[test]
fn version_1_7_adds_families_and_drops_curve() {
    let t = Tree::new("v17");
    assert_eq!(t.scan(&["--cbom-spec", "1.7"]).status.code(), Some(0));
    let (_, bom) = t.read("cbom.cdx.json");
    assert_eq!(bom["specVersion"], "1.7");
    assert_eq!(
        algorithm(find(&bom, "ML-KEM-768"), "algorithmFamily"),
        "ML-KEM"
    );
    assert_eq!(
        algorithm(find(&bom, "X25519"), "ellipticCurve"),
        "other/Curve25519"
    );
    assert!(
        !has_key(&bom["components"], "curve"),
        "curve is deprecated in 1.7"
    );
    // The configuration key selects the version too.
    std::fs::write(
        t.root.join(".scoras-pqc.toml"),
        "[scan]\ncbom_spec = \"1.7\"\n",
    )
    .unwrap();
    assert_eq!(t.scan(&[]).status.code(), Some(0));
    assert_eq!(t.read("cbom.cdx.json").1["specVersion"], "1.7");
    // An unknown version is a usage error.
    assert_eq!(t.scan(&["--cbom-spec", "1.5"]).status.code(), Some(3));
}

#[test]
fn cbom_is_scan_only() {
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .args(["tls", "example.com", "--format", "cbom"])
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

fn load(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

#[test]
fn cbom_matches_the_official_schemas() {
    let dir = official_schemas();
    for (spec, extra) in [
        ("1.6", &["spdx.schema.json", "jsf-0.82.schema.json"][..]),
        (
            "1.7",
            &[
                "spdx.schema.json",
                "jsf-0.82.schema.json",
                "cryptography-defs.schema.json",
            ][..],
        ),
    ] {
        let sub = dir.join(format!("cyclonedx-{spec}"));
        let main = sub.join(format!("bom-{spec}.schema.json"));
        let Some(schema) = load(&main) else {
            assert!(
                std::env::var_os("SCORAS_PQC_REQUIRE_SCHEMAS").is_none(),
                "{} is missing: run scripts/fetch-schemas.sh",
                main.display()
            );
            eprintln!(
                "skipped: {} not found (run scripts/fetch-schemas.sh)",
                main.display()
            );
            return;
        };
        let parts: Vec<(String, Value)> = extra
            .iter()
            .map(|f| {
                let v = load(&sub.join(f)).unwrap_or_else(|| panic!("{f} is missing"));
                (format!("http://cyclonedx.org/schema/{f}"), v)
            })
            .collect();
        let mut builder = jsonschema::Registry::new();
        for (uri, v) in &parts {
            builder = builder.add(uri, v).unwrap();
        }
        let registry = builder.prepare().unwrap();
        let validator = jsonschema::options()
            .with_registry(&registry)
            .should_validate_formats(true)
            .build(&schema)
            .expect("official CycloneDX schema compiles");
        let check = |bom: &Value, what: &str| {
            let errors: Vec<String> = validator
                .iter_errors(bom)
                .map(|e| format!("  {} at `{}`", e, e.instance_path()))
                .collect();
            assert!(
                errors.is_empty(),
                "CycloneDX {spec}, {what}:\n{}",
                errors.join("\n")
            );
        };
        let t = Tree::new(&format!("schema-{spec}"));
        assert_eq!(t.scan(&["--cbom-spec", spec]).status.code(), Some(0));
        let bom = t.read("cbom.cdx.json").1;
        check(&bom, "scan with every asset type");
        let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/demo-app");
        let out = t.root.with_extension("demo");
        let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(&demo)
            .arg("--out")
            .arg(&out)
            .args(["--format", "cbom", "--cbom-spec", spec, "-q"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0));
        let demo_bom = load(&out.join("cbom.cdx.json")).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        check(&demo_bom, "scan of the demo project");
        // Keys and certificates parsed from files and from configuration.
        for rule in ["classical-certificate", "classical-public-key"] {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/rules")
                .join(rule);
            let out = t.root.with_extension(rule);
            let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
                .arg("scan")
                .arg("--root")
                .arg(&dir)
                .arg("--out")
                .arg(&out)
                .args(["--format", "cbom", "--cbom-spec", spec, "-q"])
                .output()
                .unwrap();
            assert!(matches!(o.status.code(), Some(0 | 1)), "{o:?}");
            let bom = load(&out.join("cbom.cdx.json")).unwrap();
            let _ = std::fs::remove_dir_all(&out);
            assert!(!components(&bom).is_empty());
            check(&bom, rule);
        }
        // The `cert` command, on the same fixtures.
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rules");
        let out = t.root.with_extension("cert");
        let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("cert")
            .arg(fixtures.join("classical-certificate/positive.yaml"))
            .arg(fixtures.join("classical-public-key/positive.jwks"))
            .arg("--out")
            .arg(&out)
            .args(["--format", "cbom", "--cbom-spec", spec, "-q"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        let bom = load(&out.join("cbom.cdx.json")).unwrap();
        let _ = std::fs::remove_dir_all(&out);
        assert!(
            components(&bom)
                .iter()
                .any(|c| c["cryptoProperties"]["assetType"] == "certificate")
        );
        check(&bom, "cert");
        if spec == "1.6" {
            let sample =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/reports/cbom.cdx.json");
            check(&load(&sample).unwrap(), "examples/reports/cbom.cdx.json");
        }
        // The schema check is not vacuous.
        let mut broken = bom.clone();
        broken["components"][0]["cryptoProperties"]["assetType"] = "spell".into();
        assert!(validator.iter_errors(&broken).next().is_some());
    }
}

fn property<'a>(c: &'a Value, name: &str) -> &'a str {
    c["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == format!("scoras-pqc:{name}"))
        .unwrap_or_else(|| panic!("no property `{name}` in {c:#}"))["value"]
        .as_str()
        .unwrap()
}

#[test]
fn every_component_says_how_it_was_found() {
    let t = Tree::new("evidence");
    let o = t.scan(&[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let (_, bom) = t.read("cbom.cdx.json");
    for c in components(&bom) {
        let confidence = property(c, "confidence");
        let expected = match confidence {
            "high" => 0.9,
            "medium" => 0.6,
            "low" => 0.3,
            other => panic!("confidence `{other}` in {c:#}"),
        };
        for d in property(c, "detection").split(',') {
            assert!(
                ["pattern", "ast", "parsed", "network"].contains(&d),
                "{c:#}"
            );
        }
        let contexts: Vec<&str> = property(c, "context").split(',').collect();
        for x in &contexts {
            assert!(
                [
                    "production",
                    "test",
                    "vendor",
                    "generated",
                    "docs",
                    "example"
                ]
                .contains(x),
                "{c:#}"
            );
        }
        let identity = c["evidence"]["identity"].as_array().unwrap();
        assert_eq!(identity.len(), 1, "{c:#}");
        assert_eq!(identity[0]["field"], "name");
        assert_eq!(identity[0]["confidence"].as_f64(), Some(expected), "{c:#}");
        let methods = identity[0]["methods"].as_array().unwrap();
        assert_eq!(
            methods.len(),
            property(c, "detection").split(',').count(),
            "{c:#}"
        );
        for m in methods {
            let t = m["technique"].as_str().unwrap();
            assert!(["source-code-analysis", "other"].contains(&t), "{c:#}");
            let mc = m["confidence"].as_f64().unwrap();
            assert!(mc <= expected, "{c:#}");
            assert!(!m["value"].as_str().unwrap().is_empty());
        }
    }
}
