// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The handshake itself. The client offers X25519MLKEM768, the hybrid group
//! that current browsers offer, then X25519, P-256 and P-384. The rest of the
//! ClientHello (extensions, cipher suites) is that of rustls, not a browser's.
//! Session resumption is disabled so every round performs a full handshake.
//! No application data is ever written to the connection.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::cert;
use super::targets::Target;
use super::{Measurement, Status};
use crate::clock;

/// Key-exchange groups offered, in preference order.
pub const OFFERED_GROUPS: &[&str] = &["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"];

/// Probe settings.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub rounds: u32,
    pub concurrency: usize,
    pub timeout: Duration,
    pub pause: Duration,
}

/// Build the client configuration of the probe. `extra_ca` adds trusted
/// roots from a PEM file (internal or test endpoints).
pub fn client_config(extra_ca: Option<&Path>) -> Result<Arc<ClientConfig>, String> {
    let provider = CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    };
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra_ca {
        let certs = rustls::pki_types::CertificateDer::pem_file_iter(path)
            .map_err(|e| format!("cannot read --ca {}: {e}", path.display()))?;
        let mut added = 0;
        for c in certs {
            let c = c.map_err(|e| format!("invalid certificate in {}: {e}", path.display()))?;
            roots
                .add(c)
                .map_err(|e| format!("certificate rejected in {}: {e}", path.display()))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!("no certificate found in {}", path.display()));
        }
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS configuration: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // A full handshake every round; a resumed session would hide the group.
    cfg.resumption = Resumption::disabled();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn version_name(v: rustls::ProtocolVersion) -> String {
    match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".into(),
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".into(),
        other => format!("{other:?}"),
    }
}

/// One handshake against one target.
pub async fn measure(
    target: &Target,
    round: u32,
    cfg: Arc<ClientConfig>,
    limit: Duration,
) -> Measurement {
    let mut m = Measurement {
        round,
        host: target.host.clone(),
        port: target.port,
        category: target.category.clone(),
        measured_at: clock::now_rfc3339(),
        ..Measurement::default()
    };
    let started = Instant::now();
    let result = timeout(limit, async {
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| format!("tcp: {e}"))?;
        let name = ServerName::try_from(target.host.clone())
            .map_err(|e| format!("invalid server name: {e}"))?;
        TlsConnector::from(cfg)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("tls: {e}"))
    })
    .await;
    m.latency_ms = started.elapsed().as_millis() as u64;
    match result {
        Err(_) => {
            m.status = Status::Error;
            m.error = Some(format!("timed out after {}s", limit.as_secs()));
        }
        Ok(Err(e)) => {
            m.status = Status::Error;
            m.error = Some(e);
        }
        Ok(Ok(stream)) => {
            let (_, conn) = stream.get_ref();
            m.status = Status::Ok;
            m.tls_version = conn
                .protocol_version()
                .map(version_name)
                .unwrap_or_default();
            m.cipher_suite = conn
                .negotiated_cipher_suite()
                .map(|c| format!("{:?}", c.suite()))
                .unwrap_or_default();
            m.key_exchange = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            m.hybrid_pq = m.key_exchange.to_ascii_uppercase().contains("MLKEM");
            if let Some(leaf) = conn.peer_certificates().and_then(|c| c.first()) {
                let info = cert::describe(leaf.as_ref(), clock::unix_now());
                m.cert_key = info.key;
                m.cert_signature = info.signature;
                m.cert_post_quantum = info.post_quantum;
                m.cert_days_to_expiry = info.days_to_expiry;
                m.cert_issuer = info.issuer;
            }
            // Dropped without writing: the handshake is the whole probe.
        }
    }
    m
}

/// Probe every target for the requested number of rounds. Measurements are
/// returned in target order within each round; `progress` sees each one.
pub async fn probe_all(
    targets: &[Target],
    opts: &ProbeOptions,
    cfg: Arc<ClientConfig>,
    progress: &(dyn Fn(&Measurement) + Sync),
) -> Vec<Measurement> {
    let semaphore = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let mut all = Vec::with_capacity(targets.len() * opts.rounds as usize);
    for round in 1..=opts.rounds {
        let mut handles = Vec::with_capacity(targets.len());
        for t in targets {
            let (t, cfg, sem, limit) = (t.clone(), cfg.clone(), semaphore.clone(), opts.timeout);
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.expect("semaphore closed");
                measure(&t, round, cfg, limit).await
            }));
        }
        for (h, t) in handles.into_iter().zip(targets) {
            let m = h.await.unwrap_or_else(|e| Measurement {
                round,
                host: t.host.clone(),
                port: t.port,
                category: t.category.clone(),
                status: Status::Error,
                error: Some(format!("internal error: {e}")),
                measured_at: clock::now_rfc3339(),
                ..Measurement::default()
            });
            progress(&m);
            all.push(m);
        }
        if round < opts.rounds && !opts.pause.is_zero() {
            tokio::time::sleep(opts.pause).await;
        }
    }
    all
}
