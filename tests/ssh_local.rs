// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! End-to-end SSH probe (`scoras-pqc ssh`) against fake servers on
//! 127.0.0.1. Each server sends an identification string and an
//! `SSH_MSG_KEXINIT` (RFC 4253 section 7.1) with the name-lists the test
//! chooses, then waits for the client to close. The servers also record what
//! the client sent, which must be its identification string and nothing
//! else. No external network.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use scoras_pqc::ssh::{self, probe, targets::Target};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Name-lists of a fake server's KEXINIT, in RFC 4253 order.
#[derive(Clone)]
struct Lists {
    kex: &'static str,
    host_key: &'static str,
    enc_c2s: &'static str,
    enc_s2c: &'static str,
}

const HYBRID: Lists = Lists {
    kex: "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,ext-info-s,kex-strict-s-v00@openssh.com",
    host_key: "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256",
    enc_c2s: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr",
    enc_s2c: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr",
};

const CLASSIC: Lists = Lists {
    kex: "curve25519-sha256,diffie-hellman-group14-sha256,ecdh-sha2-nistp384",
    host_key: "ssh-ed25519,ssh-rsa",
    enc_c2s: "aes256-ctr,3des-cbc,made-up-cipher",
    enc_s2c: "aes256-ctr,3des-cbc",
};

fn name_list(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// A KEXINIT binary packet (unencrypted, no MAC).
fn kexinit(l: &Lists) -> Vec<u8> {
    let mut payload = vec![20u8];
    payload.extend_from_slice(&[7u8; 16]);
    name_list(&mut payload, l.kex);
    name_list(&mut payload, l.host_key);
    name_list(&mut payload, l.enc_c2s);
    name_list(&mut payload, l.enc_s2c);
    for other in ["hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
        name_list(&mut payload, other);
    }
    payload.push(0); // first_kex_packet_follows
    payload.extend_from_slice(&[0; 4]); // reserved
    wrap(payload)
}

fn wrap(payload: Vec<u8>) -> Vec<u8> {
    let mut padding = 8 - (5 + payload.len()) % 8;
    if padding < 4 {
        padding += 8;
    }
    let mut packet = Vec::new();
    packet.extend_from_slice(&((1 + payload.len() + padding) as u32).to_be_bytes());
    packet.push(padding as u8);
    packet.extend_from_slice(&payload);
    packet.extend_from_slice(&vec![0u8; padding]);
    packet
}

/// What a fake server does after the client's identification string.
#[derive(Clone)]
enum Script {
    Kexinit(Lists),
    /// Greeting lines before the identification string (RFC 4253 section 4.2).
    GreetThenKexinit(Lists),
    /// Sends the identification string and then nothing.
    Silent,
    /// Not an SSH server: sends a line that is not an identification string.
    NotSsh,
    /// A packet whose length field is absurd.
    HugePacket,
    /// A packet that is not a KEXINIT.
    WrongMessage,
}

/// Start a fake server. The returned log holds every byte the client sent.
async fn serve(script: Script) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let script = script.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let banner: &[u8] = match script {
                    Script::NotSsh => b"HTTP/1.1 400 Bad Request\r\n\r\n",
                    Script::GreetThenKexinit(_) => {
                        b"Authorized use only.\r\nSSH-2.0-OpenSSH_9.9 test\r\n"
                    }
                    _ => b"SSH-2.0-OpenSSH_9.9 test\r\n",
                };
                let _ = s.write_all(banner).await;
                let mut buf = [0u8; 4096];
                // The client's identification string comes first.
                let mut got = Vec::new();
                while !got.ends_with(b"\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                seen.lock().unwrap().extend_from_slice(&got);
                match &script {
                    Script::Kexinit(l) | Script::GreetThenKexinit(l) => {
                        let _ = s.write_all(&kexinit(l)).await;
                    }
                    Script::HugePacket => {
                        let _ = s.write_all(&[0x7f, 0xff, 0xff, 0xff, 4, 20]).await;
                    }
                    Script::WrongMessage => {
                        let _ = s.write_all(&wrap(vec![21])).await;
                    }
                    Script::Silent | Script::NotSsh => {}
                }
                // Wait for the client to close; record anything else it sends.
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => seen.lock().unwrap().extend_from_slice(&buf[..n]),
                    }
                }
            });
        }
    });
    (addr, log)
}

async fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

fn target(category: &str, port: u16) -> Target {
    Target {
        category: category.into(),
        host: "127.0.0.1".into(),
        port,
    }
}

fn opts() -> probe::ProbeOptions {
    probe::ProbeOptions {
        concurrency: 4,
        timeout: Duration::from_secs(3),
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("scoras-pqc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_classic_and_unreachable() {
    let (hyb, hyb_log) = serve(Script::Kexinit(HYBRID)).await;
    let (cls, _) = serve(Script::Kexinit(CLASSIC)).await;
    let (greet, _) = serve(Script::GreetThenKexinit(HYBRID)).await;
    let down = closed_port().await;
    let list = vec![
        target("hybrid", hyb.port()),
        target("classic", cls.port()),
        target("greeting", greet.port()),
        target("down", down),
    ];
    let obs = probe::probe_all(&list, &opts(), &|_| {}).await;
    assert_eq!(obs.len(), 4);
    let by = |c: &str| obs.iter().find(|o| o.category == c).unwrap();

    let h = by("hybrid");
    assert_eq!(h.status, ssh::Status::Ok, "{h:?}");
    assert_eq!(h.protocol_version, "2.0");
    assert_eq!(h.software, "OpenSSH_9.9 test");
    assert!(h.hybrid);
    assert_eq!(h.preferred_kex, "mlkem768x25519-sha256");
    // Signalling names are not key exchange algorithms.
    assert!(
        h.kex
            .iter()
            .all(|k| !k.name.starts_with("ext-info") && !k.name.starts_with("kex-strict"))
    );
    let names: Vec<&str> = h.kex.iter().map(|k| k.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "ecdh-sha2-nistp256"
        ]
    );
    // The vendor-suffixed name is the same algorithm as the standard one.
    assert_eq!(
        h.kex[1].algorithm.as_deref(),
        Some("sntrup761x25519-sha512")
    );
    assert_eq!(h.kex[2].algorithm.as_deref(), Some("X25519"));
    assert_eq!(h.kex[3].parameter.as_deref(), Some("P-256"));
    assert_eq!(h.host_key[0].algorithm.as_deref(), Some("EdDSA"));
    assert_eq!(h.host_key[1].algorithm.as_deref(), Some("RSA"));
    assert_eq!(h.host_key[2].algorithm.as_deref(), Some("ECDSA"));
    // Ciphers of both directions, each once.
    let enc: Vec<&str> = h.encryption.iter().map(|k| k.name.as_str()).collect();
    assert_eq!(
        enc,
        [
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-ctr"
        ]
    );
    assert_eq!(
        h.encryption[0].algorithm.as_deref(),
        Some("ChaCha20-Poly1305")
    );
    assert_eq!(h.encryption[1].algorithm.as_deref(), Some("AES-256"));

    let c = by("classic");
    assert!(!c.hybrid);
    assert_eq!(c.preferred_kex, "curve25519-sha256");
    let unknown = c
        .encryption
        .iter()
        .find(|e| e.name == "made-up-cipher")
        .unwrap();
    assert!(unknown.algorithm.is_none() && unknown.quantum_status.is_none());
    let des = c.encryption.iter().find(|e| e.name == "3des-cbc").unwrap();
    assert_eq!(des.algorithm.as_deref(), Some("3DES"));

    assert_eq!(by("greeting").status, ssh::Status::Ok);
    assert!(by("greeting").hybrid);

    let d = by("down");
    assert_eq!(d.status, ssh::Status::Error);
    assert!(d.error.as_deref().unwrap().starts_with("tcp:"), "{d:?}");

    let findings = ssh::findings(&obs);
    let rule_for = |port: u16| -> Vec<&str> {
        findings
            .iter()
            .filter(|f| f.port == Some(port))
            .map(|f| f.rule.as_str())
            .collect()
    };
    assert_eq!(rule_for(hyb.port()), ["ssh-hybrid-kex"]);
    assert_eq!(rule_for(cls.port()), ["ssh-no-hybrid-kex"]);
    assert_eq!(rule_for(down), ["ssh-unreachable"]);
    assert_eq!(findings[0].rule, "ssh-no-hybrid-kex", "high severity first");
    let hf = findings
        .iter()
        .find(|f| f.rule == "ssh-hybrid-kex")
        .unwrap();
    assert_eq!(hf.detection, scoras_pqc::model::Detection::Network);
    assert_eq!(hf.host.as_deref(), Some("127.0.0.1"));
    assert!(
        hf.evidence.contains("mlkem768x25519-sha256"),
        "{}",
        hf.evidence
    );
    let cf = findings
        .iter()
        .find(|f| f.rule == "ssh-no-hybrid-kex")
        .unwrap();
    assert_eq!(
        cf.asset.as_ref().unwrap().algorithm.as_deref(),
        Some("X25519")
    );

    // The probe sent its identification string and nothing else.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sent = String::from_utf8(hyb_log.lock().unwrap().clone()).unwrap();
    assert!(sent.starts_with("SSH-2.0-"), "{sent:?}");
    assert!(sent.ends_with("\r\n"), "{sent:?}");
    assert_eq!(sent.matches('\n').count(), 1, "{sent:?}");
    assert!(sent.len() < 80, "{sent:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broken_servers_are_errors_not_passes() {
    let (silent, _) = serve(Script::Silent).await;
    let (http, _) = serve(Script::NotSsh).await;
    let (huge, _) = serve(Script::HugePacket).await;
    let (wrong, _) = serve(Script::WrongMessage).await;
    let mut quick = opts();
    quick.timeout = Duration::from_secs(1);
    let list = vec![
        target("silent", silent.port()),
        target("http", http.port()),
        target("huge", huge.port()),
        target("wrong", wrong.port()),
    ];
    let obs = probe::probe_all(&list, &quick, &|_| {}).await;
    for o in &obs {
        assert_eq!(o.status, ssh::Status::Error, "{}: {o:?}", o.category);
        assert!(o.kex.is_empty() && !o.hybrid);
    }
    let by = |c: &str| obs.iter().find(|o| o.category == c).unwrap();
    assert!(by("silent").error.as_deref().unwrap().contains("timed out"));
    assert!(
        by("http")
            .error
            .as_deref()
            .unwrap()
            .contains("identification")
    );
    assert!(by("huge").error.as_deref().unwrap().contains("too large"));
    assert!(by("wrong").error.as_deref().unwrap().contains("KEXINIT"));
    assert!(
        ssh::findings(&obs)
            .iter()
            .all(|f| f.rule == "ssh-unreachable")
    );
}

/// The schema with unknown fields forbidden in every object, so that a field
/// the report writes and the schema does not declare fails the test.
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

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("ssh")
        .args(args)
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn command_writes_every_format() {
    let (hyb, _) = serve(Script::Kexinit(HYBRID)).await;
    let (cls, _) = serve(Script::Kexinit(CLASSIC)).await;
    let dir = temp_dir("ssh-cmd");
    let a = format!("127.0.0.1:{}", hyb.port());
    let b = format!("127.0.0.1:{}", cls.port());
    let out = dir.join("out");
    let o = tokio::task::spawn_blocking({
        let (a, b, out) = (a.clone(), b.clone(), out.clone());
        move || {
            run(&[
                &a,
                &b,
                "--format",
                "md,json,csv,cbom",
                "--out",
                out.to_str().unwrap(),
                "--timeout",
                "3",
                "--lang",
                "en",
            ])
        }
    })
    .await
    .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");

    let md = std::fs::read_to_string(out.join("ssh-report.md")).unwrap();
    assert!(md.contains("mlkem768x25519-sha256") && md.contains("curve25519-sha256"));
    assert!(md.contains("not a certification"), "{md}");

    let json: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("ssh.json")).unwrap()).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["kind"], "ssh");
    assert_eq!(json["summary"]["endpoints"], 2);
    assert_eq!(json["summary"]["hybrid"], 1);
    assert_eq!(json["endpoints"][0]["software"], "OpenSSH_9.9 test");
    // Every field the report writes is declared in schemas/ssh.schema.json.
    let schema: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/ssh.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(&strict(schema))
        .expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(&json)
        .map(|e| format!("  {} at `{}`", e, e.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "ssh.json:
{}",
        errors.join(
            "
"
        )
    );

    let csv = std::fs::read_to_string(out.join("ssh-endpoints.csv")).unwrap();
    assert!(csv.starts_with("category,host,port,status,"), "{csv}");
    assert_eq!(csv.lines().count(), 3);

    let cbom: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("ssh.cdx.json")).unwrap()).unwrap();
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    let comps = cbom["components"].as_array().unwrap();
    let protocols: Vec<&Value> = comps
        .iter()
        .filter(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .collect();
    assert_eq!(protocols.len(), 2);
    assert_eq!(
        protocols[0]["cryptoProperties"]["protocolProperties"]["type"],
        "ssh"
    );
    assert_eq!(
        protocols[0]["cryptoProperties"]["protocolProperties"]["version"],
        "2.0"
    );

    // --fail-on counts the classic server's high finding.
    let o = tokio::task::spawn_blocking({
        let (a, b, out) = (a.clone(), b.clone(), out.clone());
        move || {
            run(&[
                &a,
                &b,
                "--out",
                out.to_str().unwrap(),
                "--fail-on",
                "high",
                "-q",
            ])
        }
    })
    .await
    .unwrap();
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn command_rejects_bad_arguments() {
    assert_eq!(run(&[]).status.code(), Some(3), "no target");
    let o = run(&["127.0.0.1", "--format", "sarif"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("md, json, csv or cbom"));
    assert_eq!(
        run(&["127.0.0.1", "--format", "svg"]).status.code(),
        Some(3)
    );
}

#[test]
fn command_exits_2_when_nothing_is_reachable() {
    let dir = temp_dir("ssh-down");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let o = run(&[
        &format!("127.0.0.1:{port}"),
        "--out",
        dir.to_str().unwrap(),
        "--timeout",
        "2",
        "-q",
    ]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    std::fs::remove_dir_all(&dir).ok();
}

fn official_schemas() -> PathBuf {
    std::env::var_os("SCORAS_PQC_SCHEMAS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target/official-schemas"))
}

fn load(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

/// The CBOM of an SSH run validates against the official CycloneDX schemas.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cbom_matches_the_official_schemas() {
    let dir_schemas = official_schemas();
    let (hyb, _) = serve(Script::Kexinit(HYBRID)).await;
    let (cls, _) = serve(Script::Kexinit(CLASSIC)).await;
    let out = temp_dir("ssh-schema");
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
        let sub = dir_schemas.join(format!("cyclonedx-{spec}"));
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
        let args = [
            format!("127.0.0.1:{}", hyb.port()),
            format!("127.0.0.1:{}", cls.port()),
            "--format".into(),
            "cbom".into(),
            "--cbom-spec".into(),
            spec.into(),
            "--out".into(),
            out.to_str().unwrap().into(),
            "-q".into(),
        ];
        let o = tokio::task::spawn_blocking(move || {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            run(&a)
        })
        .await
        .unwrap();
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        let bom = load(&out.join("ssh.cdx.json")).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&bom)
            .map(|e| format!("  {} at `{}`", e, e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "CycloneDX {spec}:\n{}",
            errors.join("\n")
        );
        // Every reference points at a component of the same BOM.
        let refs: Vec<&str> = bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["bom-ref"].as_str())
            .collect();
        for c in bom["components"].as_array().unwrap() {
            let pp = &c["cryptoProperties"]["protocolProperties"];
            for r in pp["cryptoRefArray"].as_array().into_iter().flatten() {
                assert!(refs.contains(&r.as_str().unwrap()), "dangling {r}");
            }
        }
    }
    std::fs::remove_dir_all(&out).ok();
}
