// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Proof that `scan` is offline.
//!
//! Three independent checks:
//!
//! 1. Static: the modules on the `scan` path reference no network API, and the
//!    scanner does not depend on the TLS module.
//! 2. Syscalls (Linux, when `strace` is installed): `scan` opens no IPv4 or IPv6
//!    socket. A `tls` run under the same trace is the positive control that
//!    proves the trace would catch one.
//! 3. Namespace (Linux, when unprivileged user namespaces are allowed): `scan`
//!    inside a network namespace with no interfaces produces exactly the same
//!    findings as a normal run.
//!
//! Checks 2 and 3 print a notice and pass when their tool is unavailable; CI
//! installs `strace` and repeats check 3 with `sudo unshare --net`.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_scoras-pqc");

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    files.sort();
    files
}

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("scoras-pqc-offline-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Network APIs that must not appear in any module on the `scan` path.
const NETWORK_APIS: &[&str] = &[
    "std::net",
    "tokio",
    "rustls::",
    "tokio_rustls",
    "webpki",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "lookup_host",
    "socket2",
];

#[test]
fn scan_path_modules_reference_no_network_api() {
    let src = repo().join("src");
    let mut files = rust_files(&src.join("scan"));
    files.extend(rust_files(&src.join("output")));
    files.extend(rust_files(&src.join("keys")));
    for name in [
        "ignore.rs",
        "model.rs",
        "catalog.rs",
        "i18n.rs",
        "clock.rs",
        "cert.rs",
        "report.rs",
    ] {
        files.push(src.join(name));
    }

    let mut violations = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source file");
        for (number, line) in text.lines().enumerate() {
            for api in NETWORK_APIS {
                if line.contains(api) {
                    violations.push(format!("{}:{}: {api}", file.display(), number + 1));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "network API on the scan path:\n{}",
        violations.join("\n")
    );
}

#[test]
fn scanner_does_not_depend_on_the_tls_module() {
    let src = repo().join("src");
    let mut files = rust_files(&src.join("scan"));
    files.extend(rust_files(&src.join("keys")));
    files.push(src.join("ignore.rs"));
    files.push(src.join("cert.rs"));
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source file");
        assert!(
            !text.contains("crate::tls") && !text.contains("super::tls"),
            "{} uses the TLS module",
            file.display()
        );
    }
}

fn run_scan(out: &Path, wrapper: &[&str]) -> std::process::Output {
    let demo = repo().join("examples/demo-app");
    let mut args: Vec<String> = wrapper.iter().map(|s| s.to_string()).collect();
    args.push(BIN.to_string());
    args.extend(
        [
            "scan",
            "--root",
            demo.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--format",
            "json",
            "-q",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    Command::new(&args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|e| panic!("run {}: {e}", args[0]))
}

fn findings(out: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(out.join("findings.json")).expect("read findings.json");
    let json: serde_json::Value = serde_json::from_str(&text).expect("parse findings.json");
    json["findings"].clone()
}

fn tool_works(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// IPv4 and IPv6 socket calls recorded in an strace log.
fn inet_calls(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log)
        .expect("read strace log")
        .lines()
        .filter(|line| line.contains("AF_INET"))
        .map(str::to_string)
        .collect()
}

#[test]
#[cfg(target_os = "linux")]
fn scan_opens_no_network_socket() {
    if !tool_works("strace", &["-V"]) {
        eprintln!("NOTICE: strace not installed; syscall check skipped");
        return;
    }
    let dir = temp_dir("strace");

    // Positive control: a TLS probe of a closed local port must show up.
    let control_log = dir.join("tls.trace");
    let status = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=%network", "-o"])
        .arg(&control_log)
        .arg(BIN)
        .args([
            "tls",
            "127.0.0.1:1",
            "--rounds",
            "1",
            "--timeout",
            "2",
            "--pause",
            "0",
            "-q",
            "--out",
        ])
        .arg(dir.join("tls-out"))
        .status()
        .expect("run strace");
    if !control_log.exists() {
        eprintln!("NOTICE: strace could not trace here ({status}); syscall check skipped");
        return;
    }
    assert!(
        !inet_calls(&control_log).is_empty(),
        "positive control failed: the trace did not record the TLS probe's socket"
    );

    // The real check: scan opens no IPv4 or IPv6 socket at all.
    let scan_log = dir.join("scan.trace");
    let out = dir.join("scan-out");
    let log = scan_log.to_str().unwrap();
    let output = run_scan(
        &out,
        &["strace", "-f", "-qq", "-e", "trace=%network", "-o", log],
    );
    assert!(
        output.status.success(),
        "scan under strace failed: {output:?}"
    );
    let calls = inet_calls(&scan_log);
    assert!(
        calls.is_empty(),
        "scan made network calls:\n{}",
        calls.join("\n")
    );

    // And neither does cert.
    let cert_log = dir.join("cert.trace");
    let fixtures = repo().join("tests/fixtures/rules");
    let status = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=%network", "-o"])
        .arg(&cert_log)
        .arg(BIN)
        .arg("cert")
        .arg(fixtures.join("classical-certificate/positive.yaml"))
        .arg(fixtures.join("classical-public-key/positive.jwks"))
        .args(["-q", "--format", "json,sarif,cbom", "--out"])
        .arg(dir.join("cert-out"))
        .status()
        .expect("run strace");
    assert!(status.success(), "cert under strace failed: {status}");
    let calls = inet_calls(&cert_log);
    assert!(
        calls.is_empty(),
        "cert made network calls:\n{}",
        calls.join("\n")
    );

    // And neither does report, which reads the files the runs above wrote.
    let report_in = dir.join("report-in");
    std::fs::create_dir_all(&report_in).expect("create report input");
    std::fs::copy(out.join("findings.json"), report_in.join("scan.json")).expect("copy scan");
    std::fs::copy(
        dir.join("cert-out").join("findings.json"),
        report_in.join("cert.json"),
    )
    .expect("copy cert");
    let report_log = dir.join("report.trace");
    let status = Command::new("strace")
        .args(["-f", "-qq", "-e", "trace=%network", "-o"])
        .arg(&report_log)
        .arg(BIN)
        .arg("report")
        .arg("--in")
        .arg(&report_in)
        .args(["-q", "--format", "cbom,md,json", "--out"])
        .arg(dir.join("report-out"))
        .status()
        .expect("run strace");
    assert!(status.success(), "report under strace failed: {status}");
    let calls = inet_calls(&report_log);
    assert!(
        calls.is_empty(),
        "report made network calls:\n{}",
        calls.join("\n")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(target_os = "linux")]
fn scan_gives_the_same_findings_without_network() {
    if !tool_works("unshare", &["-rn", "true"]) {
        eprintln!("NOTICE: unprivileged network namespaces unavailable; namespace check skipped");
        return;
    }
    let dir = temp_dir("netns");
    let normal = dir.join("normal");
    let isolated = dir.join("isolated");

    let output = run_scan(&normal, &[]);
    assert!(output.status.success(), "normal scan failed: {output:?}");
    let output = run_scan(&isolated, &["unshare", "-rn"]);
    assert!(
        output.status.success(),
        "scan without network failed: {output:?}"
    );

    let expected = findings(&normal);
    assert!(
        expected.as_array().is_some_and(|f| !f.is_empty()),
        "demo app produced no findings"
    );
    assert_eq!(
        findings(&isolated),
        expected,
        "findings differ without network"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
