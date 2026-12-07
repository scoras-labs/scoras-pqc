// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Key and certificate files end to end: PEM, DER and private key files
//! written at run time (none are committed, see `.gitignore`), scanned by
//! the binary, and reported in every format without any part of a private
//! key.

use std::path::{Path, PathBuf};
use std::process::Command;

use data_encoding::BASE64;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519,
    PKCS_RSA_SHA256, date_time_ymd,
};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_scoras-pqc");

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("scoras-pqc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn key_and_certificate_files() {
    let dir = temp_dir("key-files");
    let root = dir.join("repo");

    let rsa = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.not_before = date_time_ymd(2026, 1, 1);
    params.not_after = date_time_ymd(2040, 1, 1);
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "example.com");
    let cert = params.self_signed(&rsa).unwrap();
    write(&root.join("certs/ca.crt"), cert.pem());
    write(&root.join("certs/ca.der"), cert.der());
    write(&root.join("certs/server.key"), rsa.serialize_pem());
    let ed = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    write(&root.join("keys/signing.der"), ed.serialize_der());
    let ec = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    write(&root.join("keys/verify.pub"), ec.public_key_pem());

    let out = dir.join("report");
    let status = Command::new(BIN)
        .args(["scan", "--format", "json,sarif,cbom,csv,md", "--root"])
        .arg(&root)
        .arg("--out")
        .arg(&out)
        .status()
        .unwrap();
    assert!(matches!(status.code(), Some(0 | 1)), "{status:?}");

    let reports: Vec<PathBuf> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let json_path = reports
        .iter()
        .find(|p| {
            p.extension().is_some_and(|e| e == "json") && !p.to_string_lossy().contains("cbom")
        })
        .expect("JSON report");
    let report: Value = serde_json::from_str(&std::fs::read_to_string(json_path).unwrap()).unwrap();
    let mut found: Vec<(String, String, Option<u64>, String, String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["rule"].as_str().unwrap().to_string(),
                f["line"].as_u64(),
                f["detection"].as_str().unwrap().to_string(),
                f["asset"]["parameter"].as_str().unwrap_or("").to_string(),
                f["evidence"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    found.sort();
    let note = "(after 2035, when NIST IR 8547 disallows it)";
    let cert_evidence = format!(
        "X.509 certificate CN=example.com: key RSA-2048, signature RSA-SHA256, notAfter 2040-01-01 {note}"
    );
    let expected = [
        (
            "certs/ca.crt",
            "classical-certificate",
            Some(1),
            "RSA-2048",
            cert_evidence.as_str(),
        ),
        (
            "certs/ca.der",
            "classical-certificate",
            None,
            "RSA-2048",
            cert_evidence.as_str(),
        ),
        (
            "certs/server.key",
            "private-key-block",
            Some(1),
            "RSA-2048",
            "private key RSA-2048 (PEM)",
        ),
        (
            "keys/signing.der",
            "private-key-block",
            None,
            "Ed25519",
            "private key Ed25519 (DER)",
        ),
        (
            "keys/verify.pub",
            "classical-public-key",
            Some(1),
            "P-256",
            "public key EC P-256 (PEM)",
        ),
    ];
    assert_eq!(found.len(), expected.len(), "{found:#?}");
    for ((file, rule, line, detection, parameter, evidence), want) in found.iter().zip(expected) {
        assert_eq!(
            (
                file.as_str(),
                rule.as_str(),
                *line,
                parameter.as_str(),
                evidence.as_str()
            ),
            (want.0, want.1, want.2, want.3, want.4)
        );
        assert_eq!(detection, "parsed");
    }

    // Certificates carry their names and validity, in JSON and in the CBOM.
    for (file, format) in [("certs/ca.crt", "PEM"), ("certs/ca.der", "DER")] {
        let f = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["file"] == file)
            .unwrap();
        let c = &f["certificate"];
        assert_eq!(c["kind"], "certificate");
        assert_eq!(c["format"], format);
        assert_eq!(c["subject"], "CN=example.com");
        assert_eq!(c["issuer"], "CN=example.com");
        assert_eq!(c["not_before"], "2026-01-01T00:00:00Z");
        assert_eq!(c["not_after"], "2040-01-01T00:00:00Z");
        assert_eq!(c["signature_algorithm"], "RSA-SHA256");
        assert!(c["serial_number"].as_str().is_some_and(|s| !s.is_empty()));
    }
    let cbom: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("cbom.cdx.json")).unwrap()).unwrap();
    let mut extensions: Vec<&str> = cbom["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
        .map(|c| {
            let p = &c["cryptoProperties"]["certificateProperties"];
            assert_eq!(p["subjectName"], "CN=example.com");
            assert_eq!(p["notValidAfter"], "2040-01-01T00:00:00Z");
            assert_eq!(p["certificateFormat"], "X.509");
            p["certificateExtension"].as_str().unwrap()
        })
        .collect();
    extensions.sort_unstable();
    assert_eq!(extensions, ["crt", "der"]);

    // No report holds any part of a private key.
    let secrets = [
        BASE64.encode(&rsa.serialize_der()),
        BASE64.encode(&ed.serialize_der()),
    ];
    for report in &reports {
        let text = std::fs::read_to_string(report).unwrap();
        for secret in &secrets {
            for chunk in secret.as_bytes().chunks(16).filter(|c| c.len() == 16) {
                let chunk = std::str::from_utf8(chunk).unwrap();
                assert!(
                    !text.contains(chunk),
                    "{} contains private key material",
                    report.display()
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
