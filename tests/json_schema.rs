// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The JSON reports and the baseline file match the published schemas in
//! `schemas/`, and the schemas list the same enum values as the code.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use scoras_pqc::model::{
    Category, CertificateKind, ClassicalStatus, Confidence, Context, Detection, Primitive,
    QuantumStatus, Severity, Usage,
};
use scoras_pqc::output::{TlsReport, json};
use scoras_pqc::policy::{PolicyStatus, Profile};
use scoras_pqc::scan::suppress::SuppressionStatus;
use scoras_pqc::tls::{self, Measurement, Status};
use serde_json::Value;

const SCHEMAS: &[&str] = &["findings", "tls", "ssh", "baseline", "report"];

fn manifest() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn load(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn schema(name: &str) -> Value {
    load(&manifest().join(format!("schemas/{name}.schema.json")))
}

/// The schema with unknown fields forbidden in every object. The published
/// schemas allow unknown fields, so that a consumer validating with an older
/// schema keeps working after a minor release adds one; the tests use this
/// strict form, so every field the reports write must be declared.
fn strict(mut v: Value) -> Value {
    fn close(v: &mut Value) {
        match v {
            Value::Object(map) => {
                if map.contains_key("properties") {
                    map.insert("additionalProperties".into(), Value::Bool(false));
                }
                map.values_mut().for_each(close);
            }
            Value::Array(items) => items.iter_mut().for_each(close),
            _ => {}
        }
    }
    close(&mut v);
    v
}

/// Errors from validating `instance` against `schema`, formats included.
fn errors(schema: &Value, instance: &Value) -> Vec<String> {
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(schema)
        .expect("schema compiles");
    validator
        .iter_errors(instance)
        .map(|e| format!("  {} at `{}`", e, e.instance_path()))
        .collect()
}

/// Validate `instance` against the strict form of `schemas/<name>.schema.json`.
fn check(name: &str, instance: &Value, what: &str) {
    let errors = errors(&strict(schema(name)), instance);
    assert!(
        errors.is_empty(),
        "{what} does not match schemas/{name}.schema.json:\n{}",
        errors.join("\n")
    );
}

#[test]
fn schemas_are_valid_and_identified() {
    for name in SCHEMAS {
        let s = schema(name);
        jsonschema::meta::validate(&s)
            .unwrap_or_else(|e| panic!("{name}.schema.json is not a valid schema: {e}"));
        assert_eq!(
            s["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{name}"
        );
        let id = s["$id"].as_str().unwrap();
        assert!(
            id.ends_with(&format!("/schemas/{name}.schema.json")),
            "{id}"
        );
    }
}

#[test]
fn sample_reports_match() {
    let reports = manifest().join("examples/reports");
    check(
        "findings",
        &load(&reports.join("findings.json")),
        "examples/reports/findings.json",
    );
    check(
        "tls",
        &load(&reports.join("tls.json")),
        "examples/reports/tls.json",
    );
}

#[test]
fn schemas_reject_what_they_should() {
    let sample = load(&manifest().join("examples/reports/findings.json"));
    let published = schema("findings");
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = sample.clone();
        f(&mut v);
        v
    };
    // An unknown field passes the published schema and fails the strict one.
    let extra = mutate(&|v| v["findings"][0]["new_field"] = Value::Bool(true));
    assert!(errors(&published, &extra).is_empty());
    assert!(!errors(&strict(published.clone()), &extra).is_empty());
    for (what, bad) in [
        (
            "unknown severity",
            mutate(&|v| v["findings"][0]["severity"] = "critical".into()),
        ),
        (
            "short fingerprint",
            mutate(&|v| v["findings"][0]["fingerprint"] = "abc".into()),
        ),
        (
            "missing rule",
            mutate(&|v| {
                v["findings"][0].as_object_mut().unwrap().remove("rule");
            }),
        ),
        (
            "other schema_version",
            mutate(&|v| v["schema_version"] = 2.into()),
        ),
        ("line 0", mutate(&|v| v["findings"][0]["line"] = 0.into())),
        (
            "not a URI",
            mutate(&|v| v["tool"]["url"] = "not a uri".into()),
        ),
    ] {
        assert!(!errors(&published, &bad).is_empty(), "{what} was accepted");
    }
}

fn enum_values(s: &Value, def: &str) -> BTreeSet<String> {
    s["$defs"][def]["enum"]
        .as_array()
        .unwrap_or_else(|| panic!("$defs/{def} has no enum"))
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

fn ids<T: Copy>(all: &[T], as_str: fn(T) -> &'static str) -> BTreeSet<String> {
    all.iter().map(|v| as_str(*v).to_string()).collect()
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

#[test]
fn schema_enums_match_the_code() {
    let s = schema("findings");
    let pairs = [
        ("severity", ids(&Severity::ALL, Severity::as_str)),
        ("category", ids(&Category::ALL, Category::as_str)),
        ("confidence", ids(&Confidence::ALL, Confidence::as_str)),
        ("detection", ids(&Detection::ALL, Detection::as_str)),
        ("context", ids(&Context::ALL, Context::as_str)),
        ("primitive", ids(&Primitive::ALL, Primitive::as_str)),
        (
            "quantum_status",
            ids(&QuantumStatus::ALL, QuantumStatus::as_str),
        ),
        (
            "classical_status",
            ids(&ClassicalStatus::ALL, ClassicalStatus::as_str),
        ),
        ("usage", ids(&Usage::ALL, Usage::as_str)),
        (
            "policy_status",
            ids(&PolicyStatus::ALL, PolicyStatus::as_str),
        ),
        ("policy_profile", ids(&Profile::ALL, Profile::as_str)),
        (
            "certificate_kind",
            ids(&CertificateKind::ALL, CertificateKind::as_str),
        ),
    ];
    for (def, code) in &pairs {
        assert_eq!(&enum_values(&s, def), code, "$defs/{def}");
    }
    let summary = &s["properties"]["summary"]["properties"];
    assert_eq!(
        keys(&summary["by_context"]["properties"]),
        ids(&Context::ALL, Context::as_str)
    );
    assert_eq!(
        keys(&summary["by_quantum_status"]["properties"]),
        ids(&QuantumStatus::ALL, QuantumStatus::as_str)
    );
    let status: BTreeSet<String> = s["$defs"]["suppression"]["properties"]["status"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        status,
        ids(
            &[
                SuppressionStatus::Active,
                SuppressionStatus::Expired,
                SuppressionStatus::Rejected
            ],
            SuppressionStatus::as_str
        )
    );
    // The definitions the reports share are the same in every file.
    let t = schema("tls");
    for def in keys(&t["$defs"]) {
        if let Some(own) = s["$defs"].get(&def) {
            assert_eq!(
                own, &t["$defs"][&def],
                "$defs/{def} differs between schemas"
            );
        }
    }
    let r = schema("report");
    for (other, name) in [(&s, "findings"), (&t, "tls")] {
        for def in keys(&r["$defs"]) {
            if let Some(own) = other["$defs"].get(&def) {
                assert_eq!(
                    own, &r["$defs"][&def],
                    "$defs/{def} differs between report and {name}"
                );
            }
        }
    }
    let ssh = schema("ssh");
    for def in keys(&ssh["$defs"]) {
        if let Some(own) = s["$defs"].get(&def) {
            assert_eq!(
                own, &ssh["$defs"][&def],
                "$defs/{def} differs between schemas"
            );
        }
    }
    assert_eq!(
        schema("baseline")["$defs"]["fingerprint"],
        s["$defs"]["fingerprint"]
    );
}

fn scan(root: &Path, out: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("scan")
        .arg("--root")
        .arg(root)
        .arg("--out")
        .arg(out)
        .args(["--format", "json", "-q"])
        .args(extra)
        .env("LANG", "C")
        .output()
        .unwrap()
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// A scan report that uses every optional field matches the schema.
#[test]
fn scan_report_with_every_optional_field_matches() {
    let root: PathBuf =
        std::env::temp_dir().join(format!("scoras-pqc-schema-{}", std::process::id()));
    let out = root.with_extension("out");
    let _ = std::fs::remove_dir_all(&root);
    // Built at run time so this source file holds no marker itself.
    let mark = format!("{}-pqc: ignore[weak-hash]", "scoras");
    write(
        &root,
        "src/app.py",
        &format!(
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\
             etag = hashlib.md5(body).hexdigest()\n\
             pw = hashlib.md5(password.encode()).hexdigest()\n\
             a = hashlib.md5(x).hexdigest()  # {mark} reason=\"interop, tracked\" until=2999-12-31\n\
             # {mark} reason=\"old exception\" until=2001-01-01\n\
             b = hashlib.sha1(y).hexdigest()\n\
             c = hashlib.md5(z).hexdigest()  # {mark}\n"
        ),
    );
    // Server configuration read by its parser: directive, scope, protocols,
    // groups.
    write(
        &root,
        "conf/nginx.conf",
        "http {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  server {\n    server_name example.com;\n    ssl_protocols TLSv1.1 TLSv1.2;\n  }\n}\n",
    );
    write(
        &root,
        "tests/test_app.py",
        "TOKEN = \"Zx81JmVb20pLx7Rk4TsW\"\n",
    );
    // A certificate in configuration: names and validity.
    let cert = std::fs::read_to_string(
        manifest().join("tests/fixtures/rules/classical-certificate/positive.yaml"),
    )
    .unwrap();
    write(&root, "conf/tls.yaml", &cert);
    let base = root.join("pqc-baseline.json");
    let o = scan(
        &root,
        &out,
        &[
            "--write-baseline",
            base.to_str().unwrap(),
            "--policy",
            "nist-ir-8547,cnsa-2.0",
            "--policy-date",
            "2032-01-01",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let first = load(&out.join("findings.json"));
    check("findings", &first, "first scan");
    check("baseline", &load(&base), "written baseline");
    // The run really exercised the optional fields.
    let findings = first["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["usage"] == "non-security"));
    assert!(findings.iter().any(|f| f["context"] == "test"));
    assert!(
        findings
            .iter()
            .any(|f| f["certificate"]["issuer"] == "CN=example.com")
    );
    assert!(findings.iter().any(|f| f["config"]["hybrid"] == true));
    assert!(findings.iter().any(|f| {
        f["config"]["scope"] == "server example.com" && f["config"]["protocols"][0] == "TLSv1.1"
    }));
    let statuses: BTreeSet<&str> = first["suppressions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["status"].as_str().unwrap())
        .collect();
    assert_eq!(statuses, BTreeSet::from(["active", "expired", "rejected"]));
    assert!(!first["summary"]["inventory"].as_array().unwrap().is_empty());
    assert!(
        findings
            .iter()
            .any(|f| f["policy"][0]["status"] == "deprecated")
    );
    assert_eq!(first["summary"]["policy"].as_array().unwrap().len(), 2);

    // Second run: configuration file with the baseline, and one new finding.
    write(
        &root,
        ".scoras-pqc.toml",
        "[scan]\nbaseline = \"pqc-baseline.json\"\n",
    );
    write(&root, "src/new.py", "cipher = AES.new(k, AES.MODE_ECB)\n");
    let o = scan(&root, &out, &[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let second = load(&out.join("findings.json"));
    check("findings", &second, "scan with configuration and baseline");
    assert_eq!(second["summary"]["config"], ".scoras-pqc.toml");
    assert!(
        second["summary"]["baseline"]["findings_known"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(!second["findings"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&out);
}

/// The report of `cert` is a scan report: same schema.
#[test]
fn cert_report_matches() {
    let fixtures = manifest().join("tests/fixtures/rules");
    let out = std::env::temp_dir().join(format!("scoras-pqc-schema-cert-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("cert")
        .arg(fixtures.join("classical-certificate/positive.yaml"))
        .arg(fixtures.join("classical-public-key/positive.jwks"))
        .arg(fixtures.join("classical-public-key/negative.yaml"))
        .arg("--out")
        .arg(&out)
        .args(["--format", "json", "-q"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let report = load(&out.join("findings.json"));
    check("findings", &report, "cert report");
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["certificate"]["kind"] == "certificate")
    );
    assert!(findings.iter().any(|f| f["rule"] == "pqc-adoption"));
    let _ = std::fs::remove_dir_all(&out);
}

/// A TLS report with a failed endpoint matches the schema (the sample has
/// only successful handshakes).
#[test]
fn tls_report_with_a_failed_endpoint_matches() {
    let ok = Measurement {
        round: 1,
        host: "example.com".into(),
        port: 443,
        category: "default".into(),
        status: Status::Ok,
        tls_version: "TLS 1.3".into(),
        cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
        key_exchange: "X25519".into(),
        cert_key: "ECDSA P-256".into(),
        cert_signature: "ECDSA-SHA256".into(),
        cert_days_to_expiry: Some(20),
        cert_issuer: "Example CA".into(),
        latency_ms: 12,
        measured_at: "2026-12-07T00:00:00Z".into(),
        ..Default::default()
    };
    let failed = Measurement {
        round: 1,
        host: "example.org".into(),
        port: 8443,
        category: "default".into(),
        status: Status::Error,
        error: Some("connection refused".into()),
        measured_at: "2026-12-07T00:00:00Z".into(),
        ..Default::default()
    };
    let measurements = [ok, failed];
    let summaries = tls::summarize(&measurements);
    let mut findings = tls::findings(&summaries);
    scoras_pqc::fingerprint::assign(&mut findings);
    let report = TlsReport {
        generated_at: "2026-12-07T00:00:00Z".into(),
        rounds: 1,
        offered_groups: &["X25519MLKEM768", "X25519"],
        summaries: &summaries,
        categories: tls::category_rows(&summaries),
        measurements: &measurements,
        findings: &findings,
        duration_secs: 0.5,
    };
    let value: Value = serde_json::from_str(&json::tls(&report)).unwrap();
    assert!(value["endpoints"][1]["error"].is_string(), "{value}");
    check("tls", &value, "TLS report with a failed endpoint");
}

/// The consolidated report of `scan`, `tls` and `cert` output matches its
/// schema, and the schema rejects what it should.
#[test]
fn consolidated_report_matches() {
    let root: PathBuf =
        std::env::temp_dir().join(format!("scoras-pqc-schema-report-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let input = root.join("in");
    std::fs::create_dir_all(&input).unwrap();
    let reports = manifest().join("examples/reports");
    std::fs::copy(reports.join("findings.json"), input.join("scan.json")).unwrap();
    std::fs::copy(reports.join("tls.json"), input.join("tls.json")).unwrap();
    std::fs::write(input.join("other.json"), "{}").unwrap();
    // A scan evaluated with `--policy`: its findings carry the results.
    let project = root.join("project");
    write(
        &project,
        "kem.py",
        "kem = oqs.KeyEncapsulation(\"ML-KEM-768\")\n",
    );
    let scanned = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .args(["scan", "--format", "json", "-q", "--policy", "cnsa-2.0"])
        .args(["--policy-date", "2027-01-01", "--root"])
        .arg(&project)
        .arg("--out")
        .arg(root.join("policy"))
        .output()
        .unwrap();
    assert_eq!(scanned.status.code(), Some(0), "{scanned:?}");
    std::fs::copy(
        root.join("policy/findings.json"),
        input.join("scan-policy.json"),
    )
    .unwrap();
    let out = root.join("out");
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .args(["report", "--format", "json", "-q", "--in"])
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let report = load(&out.join("consolidated.json"));
    let _ = std::fs::remove_dir_all(&root);
    check("report", &report, "the consolidated report");
    assert!(report["skipped"][0]["file"] == "other.json");
    let evaluated: Vec<&Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f.get("policy"))
        .collect();
    assert_eq!(evaluated.len(), 1);
    assert_eq!(evaluated[0][0]["status"], "deprecated");
    let published = schema("report");
    for (what, bad) in [
        ("other kind", {
            let mut v = report.clone();
            v["kind"] = "scan".into();
            v
        }),
        ("other schema_version", {
            let mut v = report.clone();
            v["schema_version"] = 2.into();
            v
        }),
        ("unknown input kind", {
            let mut v = report.clone();
            v["inputs"][0]["kind"] = "cert".into();
            v
        }),
    ] {
        assert!(!errors(&published, &bad).is_empty(), "{what} was accepted");
    }
}
