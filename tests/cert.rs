// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The `cert` command end to end: files of any name and standard input,
//! the terminal description, the reports, and the errors. Keys and
//! certificates are written at run time (none are committed, see
//! `.gitignore`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use data_encoding::BASE64;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
    date_time_ymd,
};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_scoras-pqc");

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("scoras-pqc-cert-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(rel),
    )
    .unwrap()
}

/// Run `cert` in `dir` with `stdin` on standard input.
fn cert(dir: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(BIN)
        .arg("cert")
        .args(args)
        .current_dir(dir)
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn files_of_any_name_and_standard_input() {
    let dir = temp_dir("files");
    let rsa = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    let mut params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
    params.not_before = date_time_ymd(2026, 1, 1);
    params.not_after = date_time_ymd(2040, 1, 1);
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Example");
    params
        .distinguished_name
        .push(DnType::CommonName, "example.com");
    let certificate = params.self_signed(&rsa).unwrap();
    std::fs::create_dir_all(dir.join("tls")).unwrap();
    std::fs::write(dir.join("tls/server.cert.txt"), certificate.pem()).unwrap();
    std::fs::write(dir.join("blob.bin"), certificate.der()).unwrap();
    let ec = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(dir.join("key.txt"), ec.serialize_pem()).unwrap();
    std::fs::write(dir.join("README"), "nothing here\n").unwrap();

    let jwks = fixture("rules/classical-public-key/positive.jwks");
    let o = cert(
        &dir,
        &[
            "./tls/server.cert.txt",
            "blob.bin",
            "key.txt",
            "-",
            "README",
            "--format",
            "json,sarif,cbom,csv,md",
            "--out",
            "out",
        ],
        &jwks,
    );
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("README: no key or certificate found"),
        "{stderr}"
    );

    // The terminal describes each item.
    for line in [
        "tls/server.cert.txt:1  X.509 certificate (PEM)",
        "  subject      O=Example, CN=example.com",
        "  issuer       O=Example, CN=example.com",
        "  key          RSA-2048",
        "  signature    RSA-SHA256",
        "  validity     2026-01-01 to 2040-01-01 (",
        "  deadline     valid after 2035, when NIST IR 8547 disallows the algorithm",
        "  medium       classical-certificate: ",
        "blob.bin  X.509 certificate (DER)",
        "key.txt:1  private key (PEM)",
        "  key          EC P-256",
        "  high         private-key-block: ",
        "stdin:5  public key (JWK)",
        "  key ID       example-rsa",
        "5 file(s) read, 5 key(s) and certificate(s), 5 finding(s)",
    ] {
        assert!(stdout.contains(line), "missing {line:?} in:\n{stdout}");
    }

    // The reports hold the same findings, under the names given.
    let out = dir.join("out");
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("findings.json")).unwrap()).unwrap();
    let mut found: Vec<(String, String)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert_eq!(f["detection"], "parsed");
            (
                f["file"].as_str().unwrap().to_string(),
                f["rule"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    found.sort();
    let expected = [
        ("blob.bin", "classical-certificate"),
        ("key.txt", "private-key-block"),
        ("stdin", "classical-public-key"),
        ("stdin", "classical-public-key"),
        ("tls/server.cert.txt", "classical-certificate"),
    ];
    let found: Vec<(&str, &str)> = found
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(found, expected);
    assert!(
        report["root"]
            .as_str()
            .unwrap()
            .starts_with("tls/server.cert.txt, blob.bin")
    );
    let md = std::fs::read_to_string(out.join("report.md")).unwrap();
    assert!(md.starts_with("# Scoras PQC certificate and key report"));
    assert!(!md.contains(".gitignore |"), "{md}");

    // No output holds any part of the private key.
    let secret = BASE64.encode(&ec.serialize_der());
    let mut outputs = vec![stdout.to_string(), stderr.to_string()];
    for e in std::fs::read_dir(&out).unwrap() {
        outputs.push(std::fs::read_to_string(e.unwrap().path()).unwrap());
    }
    for text in &outputs {
        for chunk in secret.as_bytes().chunks(16).filter(|c| c.len() == 16) {
            assert!(!text.contains(std::str::from_utf8(chunk).unwrap()));
        }
    }

    // Every finding counts for --fail-on, whatever the path says.
    std::fs::create_dir_all(dir.join("tests")).unwrap();
    std::fs::write(dir.join("tests/ca.pem"), certificate.pem()).unwrap();
    let o = cert(
        &dir,
        &["tests/ca.pem", "--fail-on", "medium", "-q", "--out", "out"],
        "",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn errors() {
    let dir = temp_dir("errors");
    std::fs::write(dir.join("notes.txt"), "nothing here\n").unwrap();
    std::fs::create_dir_all(dir.join("certs")).unwrap();
    let cases: &[(&[&str], i32, &str)] = &[
        (&["notes.txt"], 2, "notes.txt: no key or certificate found"),
        (&["missing.pem"], 2, "cannot read missing.pem"),
        (&["certs"], 3, "certs is a directory"),
        (&["-", "-"], 3, "standard input (-) can be read only once"),
        (
            &["-", "--format", "svg"],
            3,
            "svg format is available only for `tls`",
        ),
        (&[], 3, "FILE"),
    ];
    for (args, code, message) in cases {
        let mut all = args.to_vec();
        all.extend(["--out", "out"]);
        let o = cert(&dir, &all, "");
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(*code), "{args:?}: {stderr}");
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
    assert!(!dir.join("out").exists(), "no report is written on error");
    let _ = std::fs::remove_dir_all(&dir);
}
