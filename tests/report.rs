// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `report --in DIR`: the outputs of `scan`, `tls` and `cert` merged into one
//! CBOM (docs/CBOM.md), a Markdown report and a JSON report; validation of
//! the CBOM against the official CycloneDX 1.6 and 1.7 schemas.
//!
//! The official schemas are downloaded by `scripts/fetch-schemas.sh`; without
//! them the schema test is skipped with a notice, unless
//! `SCORAS_PQC_REQUIRE_SCHEMAS` is set, as in CI.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use scoras_pqc::output::{TlsReport, json};
use scoras_pqc::tls::{self, Measurement, Status};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_scoras-pqc");
const SECRET: &str = "q81JmVb20pLx7Rk4TsWz";

fn manifest() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scoras-pqc-report-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env("LANG", "C")
        .output()
        .unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The `tls.json` of two endpoints, written by the library as `tls` does.
fn tls_json() -> String {
    let m = |host: &str, port: u16, kx: &str, key: &str, sig: &str| Measurement {
        round: 1,
        host: host.into(),
        port,
        category: "web".into(),
        status: Status::Ok,
        tls_version: "TLS 1.3".into(),
        cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
        key_exchange: kx.into(),
        hybrid_pq: kx.contains("MLKEM"),
        cert_key: key.into(),
        cert_signature: sig.into(),
        cert_days_to_expiry: Some(200),
        cert_issuer: "Example CA".into(),
        latency_ms: 12,
        measured_at: "2026-12-07T00:00:00Z".into(),
        ..Default::default()
    };
    let down = Measurement {
        round: 1,
        host: "down.example.net".into(),
        port: 443,
        category: "web".into(),
        status: Status::Error,
        error: Some("connection refused".into()),
        measured_at: "2026-12-07T00:00:00Z".into(),
        ..Default::default()
    };
    let measurements = [
        m(
            "example.com",
            443,
            "X25519MLKEM768",
            "ECDSA P-256",
            "ECDSA-SHA256",
        ),
        m("example.org", 8443, "X25519", "RSA-2048", "RSA-SHA256"),
        down,
    ];
    let summaries = tls::summarize(&measurements);
    let mut findings = tls::findings(&summaries);
    scoras_pqc::fingerprint::assign(&mut findings);
    json::tls(&TlsReport {
        generated_at: "2026-12-07T00:00:00Z".into(),
        rounds: 1,
        offered_groups: &["X25519MLKEM768", "X25519"],
        summaries: &summaries,
        categories: tls::category_rows(&summaries),
        measurements: &measurements,
        findings: &findings,
        duration_secs: 0.5,
    })
}

/// A directory with the outputs of the three commands, `<name>/in`, and the
/// path of an output directory next to it.
struct Inputs {
    root: PathBuf,
}

impl Inputs {
    fn new(name: &str) -> Inputs {
        let root = temp(name);
        let src = root.join("src");
        for (rel, body) in [
            (
                "legacy.py",
                format!(
                    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\
                     API_KEY = \"{SECRET}\"\n"
                ),
            ),
            (
                "pq.py",
                "kem = oqs.KeyEncapsulation('ML-KEM-768')\n".to_string(),
            ),
        ] {
            std::fs::create_dir_all(&src).unwrap();
            std::fs::write(src.join(rel), body).unwrap();
        }
        let dir = root.join("in");
        std::fs::create_dir_all(&dir).unwrap();
        let scan_out = root.join("scan-out");
        let o = run(&[
            "scan",
            "--root",
            src.to_str().unwrap(),
            "--out",
            scan_out.to_str().unwrap(),
            "--format",
            "json",
            "-q",
        ]);
        assert!(matches!(o.status.code(), Some(0 | 1)), "{}", stderr(&o));
        std::fs::copy(scan_out.join("findings.json"), dir.join("scan.json")).unwrap();
        let fixtures = manifest().join("tests/fixtures/rules");
        let cert_out = root.join("cert-out");
        let o = run(&[
            "cert",
            fixtures
                .join("classical-certificate/positive.yaml")
                .to_str()
                .unwrap(),
            fixtures
                .join("classical-public-key/positive.jwks")
                .to_str()
                .unwrap(),
            "--out",
            cert_out.to_str().unwrap(),
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        std::fs::copy(cert_out.join("findings.json"), dir.join("cert.json")).unwrap();
        std::fs::write(dir.join("tls.json"), tls_json()).unwrap();
        Inputs { root }
    }

    fn dir(&self) -> PathBuf {
        self.root.join("in")
    }

    fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    fn report(&self, extra: &[&str]) -> Output {
        let dir = self.dir();
        let out = self.out();
        let mut args = vec![
            "report",
            "--in",
            dir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--format",
            "cbom,md,json",
            "-q",
        ];
        args.extend_from_slice(extra);
        run(&args)
    }

    fn cbom(&self) -> Value {
        read_json(&self.out().join("consolidated.cdx.json"))
    }
}

impl Drop for Inputs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn components(bom: &Value) -> &Vec<Value> {
    bom["components"].as_array().unwrap()
}

fn by_ref<'a>(bom: &'a Value, r: &str) -> &'a Value {
    components(bom)
        .iter()
        .find(|c| c["bom-ref"] == r)
        .unwrap_or_else(|| panic!("no component with bom-ref `{r}`"))
}

fn depends_on(bom: &Value, r: &str) -> BTreeSet<String> {
    bom["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == r)
        .map(|d| {
            d["dependsOn"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn named<'a>(bom: &'a Value, name: &str) -> &'a Value {
    components(bom)
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no component `{name}`"))
}

#[test]
fn merges_the_three_inputs_into_one_cbom() {
    let t = Inputs::new("merge");
    let o = t.report(&[]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    for f in [
        "consolidated.cdx.json",
        "consolidated.md",
        "consolidated.json",
    ] {
        assert!(t.out().join(f).is_file(), "{f} not written");
    }
    let text = std::fs::read_to_string(t.out().join("consolidated.cdx.json")).unwrap();
    assert!(!text.contains(SECRET), "secret value in the CBOM");
    let bom = t.cbom();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.6");
    // From scan, from cert and from tls.
    assert_eq!(
        named(&bom, "ML-KEM-768")["cryptoProperties"]["algorithmProperties"]["primitive"],
        "kem"
    );
    assert!(components(&bom).iter().any(|c| {
        c["cryptoProperties"]["assetType"] == "certificate"
            && c["evidence"]["occurrences"][0]["location"]
                .as_str()
                .is_some_and(|l| l.ends_with("positive.yaml"))
    }));
    assert!(
        named(&bom, "TLS 1.3 example.com:443")["cryptoProperties"]["protocolProperties"]
            .is_object()
    );
    assert!(
        named(&bom, "TLS 1.3 example.org:8443")["cryptoProperties"]["protocolProperties"]
            .is_object()
    );
    // An unreachable endpoint has no protocol to describe.
    assert!(
        !components(&bom)
            .iter()
            .any(|c| c["name"].as_str().unwrap().contains("down.example.net"))
    );
    // bom-ref is unique.
    let refs: Vec<&str> = components(&bom)
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    assert_eq!(refs.iter().collect::<BTreeSet<_>>().len(), refs.len());
    // The tool says what it is.
    assert_eq!(
        bom["metadata"]["tools"]["components"][0]["name"],
        "Scoras PQC"
    );
}

#[test]
fn dependencies_link_protocol_certificate_key_and_signature() {
    let t = Inputs::new("deps");
    assert_eq!(t.report(&[]).status.code(), Some(0));
    let bom = t.cbom();
    let known: BTreeSet<&str> = components(&bom)
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    // Every reference in the graph is a component of the BOM.
    let deps = bom["dependencies"].as_array().unwrap();
    assert!(!deps.is_empty());
    let mut owners = BTreeSet::new();
    for d in deps {
        let r = d["ref"].as_str().unwrap();
        assert!(known.contains(r), "dangling ref {r}");
        assert!(owners.insert(r), "duplicate dependency entry for {r}");
        for x in d["dependsOn"].as_array().unwrap() {
            assert!(known.contains(x.as_str().unwrap()), "dangling {x}");
        }
    }

    let proto = named(&bom, "TLS 1.3 example.com:443");
    let proto_ref = proto["bom-ref"].as_str().unwrap();
    let on = depends_on(&bom, proto_ref);
    let cert_ref = on
        .iter()
        .find(|r| by_ref(&bom, r)["cryptoProperties"]["assetType"] == "certificate")
        .expect("the protocol depends on its certificate");
    // The group the endpoint negotiated.
    let kex = on
        .iter()
        .find(|r| by_ref(&bom, r)["name"] == "X25519MLKEM768")
        .expect("the protocol depends on its key exchange group");
    assert_eq!(
        by_ref(&bom, kex)["cryptoProperties"]["assetType"],
        "algorithm"
    );
    // Certificate -> key algorithm and signature algorithm.
    let chain = depends_on(&bom, cert_ref);
    let names: BTreeSet<&str> = chain
        .iter()
        .map(|r| by_ref(&bom, r)["name"].as_str().unwrap())
        .collect();
    assert!(names.contains("ECDSA P-256"), "{names:?}");
    assert!(names.contains("ECDSA SHA-256"), "{names:?}");
    let sig_ref = by_ref(&bom, cert_ref)["cryptoProperties"]["certificateProperties"]
        ["signatureAlgorithmRef"]
        .as_str()
        .unwrap();
    assert!(chain.contains(sig_ref));
    assert_eq!(by_ref(&bom, sig_ref)["name"], "ECDSA SHA-256");

    // The second endpoint has its own protocol component and certificate.
    let other = named(&bom, "TLS 1.3 example.org:8443")["bom-ref"]
        .as_str()
        .unwrap();
    let other_cert = depends_on(&bom, other)
        .into_iter()
        .find(|r| by_ref(&bom, r)["cryptoProperties"]["assetType"] == "certificate")
        .unwrap();
    assert_ne!(other_cert, *cert_ref);
    let other_chain: BTreeSet<String> = depends_on(&bom, &other_cert)
        .iter()
        .map(|r| by_ref(&bom, r)["name"].as_str().unwrap().to_string())
        .collect();
    assert!(other_chain.contains("RSA 2048"), "{other_chain:?}");

    // A certificate read from a file links its key too.
    let file_cert = components(&bom)
        .iter()
        .find(|c| {
            c["cryptoProperties"]["assetType"] == "certificate"
                && c["evidence"]["occurrences"][0]["location"]
                    .as_str()
                    .is_some_and(|l| !l.starts_with("tls://"))
        })
        .unwrap();
    assert!(!depends_on(&bom, file_cert["bom-ref"].as_str().unwrap()).is_empty());
}

#[test]
fn output_is_deterministic() {
    let t = Inputs::new("determinism");
    assert_eq!(t.report(&[]).status.code(), Some(0));
    let read = |t: &Inputs| -> BTreeMap<String, String> {
        [
            "consolidated.cdx.json",
            "consolidated.md",
            "consolidated.json",
        ]
        .iter()
        .map(|f| {
            (
                f.to_string(),
                std::fs::read_to_string(t.out().join(f)).unwrap(),
            )
        })
        .collect()
    };
    let first = read(&t);
    std::fs::remove_dir_all(t.out()).unwrap();
    assert_eq!(t.report(&[]).status.code(), Some(0));
    assert_eq!(first, read(&t), "the same inputs give the same bytes");
    // The inputs are read in name order, not directory order.
    assert!(first["consolidated.json"].contains("\"scan.json\""));
}

#[test]
fn the_json_report_lists_inputs_and_findings() {
    let t = Inputs::new("json");
    assert_eq!(t.report(&[]).status.code(), Some(0));
    let v = read_json(&t.out().join("consolidated.json"));
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["kind"], "report");
    let inputs: Vec<(&str, &str)> = v["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["file"].as_str().unwrap(), i["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(
        inputs,
        [
            ("cert.json", "scan"),
            ("scan.json", "scan"),
            ("tls.json", "tls")
        ]
    );
    assert_eq!(v["summary"]["endpoints"], 3);
    let findings = v["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["host"] == "example.com"));
    assert!(findings.iter().any(|f| f["file"] == "legacy.py"));
    assert!(
        !std::fs::read_to_string(t.out().join("consolidated.json"))
            .unwrap()
            .contains(SECRET)
    );
    let md = std::fs::read_to_string(t.out().join("consolidated.md")).unwrap();
    assert!(md.contains("example.com:443"));
    assert!(md.contains("not a certification or an audit"));
}

#[test]
fn reports_in_portuguese() {
    let t = Inputs::new("pt");
    assert_eq!(t.report(&["--lang", "pt"]).status.code(), Some(0));
    let md = std::fs::read_to_string(t.out().join("consolidated.md")).unwrap();
    assert!(md.contains("Relatório consolidado"), "{md}");
}

#[test]
fn spec_1_7_is_selectable() {
    let t = Inputs::new("v17");
    assert_eq!(t.report(&["--cbom-spec", "1.7"]).status.code(), Some(0));
    assert_eq!(t.cbom()["specVersion"], "1.7");
}

#[test]
fn leaves_the_inputs_alone_and_skips_other_json() {
    let t = Inputs::new("readonly");
    // A previous report and an unrelated JSON file sit in the same directory.
    std::fs::write(t.dir().join("package.json"), "{\"name\": \"x\"}").unwrap();
    assert_eq!(t.report(&[]).status.code(), Some(0));
    std::fs::copy(
        t.out().join("consolidated.json"),
        t.dir().join("old-report.json"),
    )
    .unwrap();
    std::fs::copy(
        t.out().join("consolidated.cdx.json"),
        t.dir().join("cbom.cdx.json"),
    )
    .unwrap();
    let snapshot = |d: &Path| -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(d)
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(&p).unwrap(),
                )
            })
            .collect()
    };
    let before = snapshot(&t.dir());
    let first = read_json(&t.out().join("consolidated.json"));
    let o = t.report(&[]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(before, snapshot(&t.dir()), "the input directory changed");
    // A previous report, a CBOM and unrelated JSON are not inputs.
    let second = read_json(&t.out().join("consolidated.json"));
    assert_eq!(first["inputs"], second["inputs"]);
    assert_eq!(first["findings"], second["findings"]);
    let skipped: BTreeSet<&str> = second["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        skipped,
        BTreeSet::from(["cbom.cdx.json", "old-report.json", "package.json"])
    );
}

#[test]
fn an_empty_directory_is_an_error() {
    let dir = temp("empty");
    let o = run(&["report", "--in", dir.to_str().unwrap(), "-q"]);
    assert_eq!(o.status.code(), Some(2));
    let e = stderr(&o);
    assert!(e.contains("no scan, tls or cert JSON"), "{e}");
    assert!(!e.contains("panicked"), "{e}");
    // Only unrelated JSON: the same error, and it says what was skipped.
    std::fs::write(dir.join("other.json"), "{\"a\": 1}").unwrap();
    let o = run(&["report", "--in", dir.to_str().unwrap(), "-q"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("other.json"), "{}", stderr(&o));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_directory_or_a_file_is_an_error() {
    let dir = temp("missing");
    let gone = dir.join("nope");
    let o = run(&["report", "--in", gone.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("nope"), "{}", stderr(&o));
    std::fs::write(dir.join("f.json"), "{}").unwrap();
    let o = run(&["report", "--in", dir.join("f.json").to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("not a directory"), "{}", stderr(&o));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_files_name_the_file_and_never_panic() {
    for (name, body, want) in [
        ("broken.json", "{\"kind\": \"scan\"", "broken.json"),
        ("array.json", "[1, 2]", ""),
        (
            "future.json",
            "{\"kind\": \"scan\", \"schema_version\": 2, \"findings\": []}",
            "schema_version 2",
        ),
        (
            "bad-findings.json",
            "{\"kind\": \"scan\", \"schema_version\": 1, \"findings\": [{\"rule\": 3}]}",
            "bad-findings.json",
        ),
        (
            "bad-tls.json",
            "{\"kind\": \"tls\", \"schema_version\": 1, \"endpoints\": \"x\", \"findings\": []}",
            "bad-tls.json",
        ),
    ] {
        let t = Inputs::new("invalid");
        std::fs::write(t.dir().join(name), body).unwrap();
        let o = t.report(&[]);
        let e = stderr(&o);
        if name == "array.json" {
            // Valid JSON that is not a report: skipped, not an error.
            assert_eq!(o.status.code(), Some(0), "{e}");
            continue;
        }
        assert_eq!(o.status.code(), Some(2), "{name}: {e}");
        assert!(e.contains(want), "{name}: {e}");
        assert!(!e.contains("panicked"), "{name}: {e}");
        assert!(
            !t.out().join("consolidated.cdx.json").exists(),
            "{name}: partial output"
        );
    }
}

#[test]
fn unsupported_formats_are_a_usage_error() {
    let t = Inputs::new("formats");
    for f in ["csv", "sarif", "svg"] {
        let o = t.report(&["--format", f]);
        assert_eq!(o.status.code(), Some(3), "{f}: {}", stderr(&o));
    }
}

#[test]
fn the_newest_run_of_an_endpoint_wins() {
    let t = Inputs::new("newest");
    // The same endpoint measured earlier, as hybrid: the later file says
    // it is not, and the report follows it.
    let mut old: Value = serde_json::from_str(&tls_json()).unwrap();
    old["generated_at"] = "2026-01-01T00:00:00Z".into();
    for e in old["endpoints"].as_array_mut().unwrap() {
        if e["host"] == "example.org" {
            e["tls_version"] = "TLS 1.2".into();
        }
    }
    std::fs::write(t.dir().join("tls-old.json"), old.to_string()).unwrap();
    assert_eq!(t.report(&[]).status.code(), Some(0));
    let bom = t.cbom();
    assert!(
        components(&bom)
            .iter()
            .any(|c| c["name"] == "TLS 1.3 example.org:8443")
    );
    assert!(
        !components(&bom)
            .iter()
            .any(|c| c["name"] == "TLS 1.2 example.org:8443")
    );
}

// ----- official schemas ---------------------------------------------------

fn official_schemas() -> PathBuf {
    std::env::var_os("SCORAS_PQC_SCHEMAS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest().join("target/official-schemas"))
}

fn load(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

#[test]
fn the_consolidated_cbom_matches_the_official_schemas() {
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
            eprintln!("skipped: {} not found", main.display());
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
        let t = Inputs::new(&format!("schema-{spec}"));
        let o = t.report(&["--cbom-spec", spec]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let bom = t.cbom();
        let errors: Vec<String> = validator
            .iter_errors(&bom)
            .map(|e| format!("  {} at `{}`", e, e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "CycloneDX {spec}, consolidated report:\n{}",
            errors.join("\n")
        );
        // The check is not vacuous: the graph is part of what it validates.
        assert!(
            bom["dependencies"]
                .as_array()
                .is_some_and(|d| !d.is_empty())
        );
        let mut broken = bom.clone();
        broken["dependencies"][0]["dependsOn"] = Value::from(3);
        assert!(validator.iter_errors(&broken).next().is_some());
    }
}
