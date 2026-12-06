// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Local TLS servers for trying `scoras-pqc tls` without the internet.
//!
//! Starts two servers on 127.0.0.1 with a throwaway test CA:
//! - a post-quantum one (`--pq` port, default 8443) that accepts X25519MLKEM768;
//! - a classic one (default 8444) that accepts only X25519.
//!
//! ```text
//! cargo run --example tls_test_server -- [--dir DIR] [--pq-port N] [--classic-port N]
//! scoras-pqc tls localhost:8443 localhost:8444 --ca DIR/ca.pem --rounds 1 --pause 0
//! ```
//!
//! Expected: `tls-hybrid-kex` on 8443 and `tls-no-hybrid-kex` on 8444.
//! The CA and its key exist only in memory and in `DIR/ca.pem` (public part).

use std::path::PathBuf;
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn port(args: &[String], name: &str, default: u16) -> u16 {
    arg_value(args, name).map_or(default, |v| {
        v.parse().unwrap_or_else(|_| {
            eprintln!("invalid {name}: {v}");
            std::process::exit(2)
        })
    })
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: tls_test_server [--dir DIR] [--pq-port N] [--classic-port N]\n\
             Starts a hybrid (X25519MLKEM768) and a classic (X25519) TLS server on 127.0.0.1."
        );
        return;
    }
    let dir = arg_value(&args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("scoras-pqc-test-ca"));
    let pq_port = port(&args, "--pq-port", 8443);
    let classic_port = port(&args, "--classic-port", 8444);

    // Throwaway CA and leaf certificate for localhost and 127.0.0.1.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "Scoras PQC Test CA");
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().expect("CA key"))
        .expect("CA certificate");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("leaf params")
        .signed_by(&leaf_key, &ca)
        .expect("leaf certificate");

    std::fs::create_dir_all(&dir).expect("create --dir");
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca.pem()).expect("write ca.pem");

    let serve = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, port: u16| {
        let provider = CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        };
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server certificate");
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        async move {
            let listener = TcpListener::bind(("127.0.0.1", port))
                .await
                .unwrap_or_else(|e| {
                    eprintln!("cannot bind 127.0.0.1:{port}: {e}");
                    std::process::exit(2)
                });
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        }
    };

    let pq = tokio::spawn(serve(
        vec![kx_group::X25519MLKEM768, kx_group::X25519],
        pq_port,
    ));
    let classic = tokio::spawn(serve(vec![kx_group::X25519], classic_port));

    println!("Scoras PQC test servers (Ctrl+C to stop)");
    println!("  post-quantum  127.0.0.1:{pq_port}   X25519MLKEM768, X25519");
    println!("  classic       127.0.0.1:{classic_port}   X25519 only");
    println!("  test CA       {}", ca_path.display());
    println!();
    println!(
        "Try: scoras-pqc tls localhost:{pq_port} localhost:{classic_port} --ca {} --rounds 1 --pause 0",
        ca_path.display()
    );
    let _ = tokio::join!(pq, classic);
}
