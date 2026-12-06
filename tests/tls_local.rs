// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! End-to-end TLS probe against in-process servers on 127.0.0.1: one that
//! supports the hybrid group, one limited to classic X25519, one with a
//! certificate close to expiry, and a closed port. No external network.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use scoras_pqc::tls::{self, probe, targets::Target};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct Pki {
    ca_pem_path: PathBuf,
    leaf_der: CertificateDer<'static>,
    leaf_key: Vec<u8>,
    expiring_der: CertificateDer<'static>,
    expiring_key: Vec<u8>,
}

fn ymd_in_days(days: i64) -> (i32, u8, u8) {
    let ts = scoras_pqc::clock::rfc3339(scoras_pqc::clock::unix_now() + days * 86_400);
    let y = ts[0..4].parse().unwrap();
    let m = ts[5..7].parse().unwrap();
    let d = ts[8..10].parse().unwrap();
    (y, m, d)
}

fn pki(dir: &std::path::Path) -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Scoras PQC Test CA");
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let ca_pem_path = dir.join("ca.pem");
    std::fs::write(&ca_pem_path, ca.pem()).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();

    let expiring_key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let (y, m, d) = ymd_in_days(10);
    p.not_after = rcgen::date_time_ymd(y, m, d);
    let expiring = p.signed_by(&expiring_key, &ca).unwrap();

    Pki {
        ca_pem_path,
        leaf_der: leaf.der().clone(),
        leaf_key: leaf_key.serialize_der(),
        expiring_der: expiring.der().clone(),
        expiring_key: expiring_key.serialize_der(),
    }
}

/// Start a TLS server that completes handshakes and closes. `hybrid` decides
/// whether X25519MLKEM768 is among the groups it accepts.
async fn serve(cert: CertificateDer<'static>, key: Vec<u8>, hybrid: bool) -> SocketAddr {
    let mut groups = vec![kx_group::X25519, kx_group::SECP256R1];
    if hybrid {
        groups.insert(0, kx_group::X25519MLKEM768);
    }
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(stream).await;
            });
        }
    });
    addr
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

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("scoras-pqc-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_classic_expiring_and_closed() {
    let dir = temp_dir("tls-lib");
    let pki = pki(&dir);
    let hyb = serve(pki.leaf_der.clone(), pki.leaf_key.clone(), true).await;
    let cls = serve(pki.leaf_der.clone(), pki.leaf_key.clone(), false).await;
    let exp = serve(pki.expiring_der.clone(), pki.expiring_key.clone(), true).await;
    let down = closed_port().await;

    let cfg = probe::client_config(Some(&pki.ca_pem_path)).unwrap();
    let opts = probe::ProbeOptions {
        rounds: 2,
        concurrency: 4,
        timeout: Duration::from_secs(5),
        pause: Duration::ZERO,
    };
    let list = vec![
        target("hybrid", hyb.port()),
        target("classic", cls.port()),
        target("expiring", exp.port()),
        target("down", down),
    ];
    let ms = probe::probe_all(&list, &opts, cfg, &|_| {}).await;
    assert_eq!(ms.len(), 8);

    let sums = tls::summarize(&ms);
    let by = |c: &str| sums.iter().find(|s| s.category == c).unwrap();

    let h = by("hybrid");
    assert!(h.hybrid, "{h:?}");
    assert_eq!(h.successful_rounds, 2);
    assert_eq!(h.key_exchange, "X25519MLKEM768");
    assert_eq!(h.tls_version, "TLS 1.3");
    // rcgen's default key is ECDSA P-384, signed with ECDSA-SHA384.
    assert_eq!(h.cert_key, "ECDSA P-384");
    assert_eq!(h.cert_signature, "ECDSA-SHA384");
    assert_eq!(h.cert_issuer, "Scoras PQC Test CA");
    assert!(!h.cert_post_quantum);

    let c = by("classic");
    assert!(!c.hybrid);
    assert_eq!(c.key_exchange, "X25519");

    let e = by("expiring");
    let days = e.cert_days_to_expiry.unwrap();
    assert!((8..=10).contains(&days), "{days}");

    let d = by("down");
    assert!(!d.reachable());
    assert!(d.error.as_deref().unwrap().starts_with("tcp:"), "{d:?}");

    let findings = tls::findings(&sums);
    let has = |rule: &str, port: u16| {
        findings
            .iter()
            .any(|f| f.rule == rule && f.port == Some(port))
    };
    assert!(has("tls-hybrid-kex", hyb.port()));
    assert!(has("tls-no-hybrid-kex", cls.port()));
    assert!(has("tls-certificate-expiring", exp.port()));
    assert!(has("tls-unreachable", down));
    assert_eq!(findings[0].rule, "tls-no-hybrid-kex", "high severity first");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_certificate_is_an_error_not_a_pass() {
    let dir = temp_dir("tls-untrusted");
    let pki = pki(&dir);
    let hyb = serve(pki.leaf_der.clone(), pki.leaf_key.clone(), true).await;
    // Without --ca the test CA is unknown: the handshake must fail.
    let cfg = probe::client_config(None).unwrap();
    let m = probe::measure(
        &target("hybrid", hyb.port()),
        1,
        cfg,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(m.status, tls::Status::Error);
    assert!(m.error.as_deref().unwrap().starts_with("tls:"), "{m:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn bad_ca_file_is_rejected() {
    let dir = temp_dir("tls-badca");
    let p = dir.join("empty.pem");
    std::fs::write(&p, "not a pem\n").unwrap();
    assert!(probe::client_config(Some(&p)).is_err());
    assert!(probe::client_config(Some(&dir.join("missing.pem"))).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_tls_subcommand() {
    let dir = temp_dir("tls-cli");
    let pki = pki(&dir);
    let hyb = serve(pki.leaf_der.clone(), pki.leaf_key.clone(), true).await;
    let cls = serve(pki.leaf_der.clone(), pki.leaf_key.clone(), false).await;
    let ca = pki.ca_pem_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .args([
                "tls",
                &format!("127.0.0.1:{}", hyb.port()),
                &format!("127.0.0.1:{}", cls.port()),
                "--rounds",
                "1",
                "--pause",
                "0",
                "--quiet",
                "--ca",
            ])
            .arg(&ca)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("tls-hybrid-kex"), "{stdout}");
    assert!(stdout.contains("tls-no-hybrid-kex"), "{stdout}");
    assert!(
        stdout.contains("2 endpoints, 2 reachable, 1 hybrid"),
        "{stdout}"
    );
    std::fs::remove_dir_all(&dir).ok();
}
