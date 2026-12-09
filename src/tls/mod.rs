// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Live TLS probe behind `scoras-pqc tls`: a browser-like handshake that offers
//! the hybrid post-quantum group `X25519MLKEM768` first. Handshake only; no
//! application data is ever sent. Cryptography is provided by rustls with the
//! aws-lc-rs provider.

pub mod cert;
pub mod probe;
pub mod targets;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{Finding, Primitive};
use crate::{algorithms, catalog};

/// Days before expiry that trigger `tls-certificate-expiring`.
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// Outcome of one handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    Error,
    Ok,
}

/// One handshake against one endpoint in one round.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Measurement {
    pub round: u32,
    pub host: String,
    pub port: u16,
    pub category: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub tls_version: String,
    pub cipher_suite: String,
    pub key_exchange: String,
    pub hybrid_pq: bool,
    pub cert_key: String,
    pub cert_signature: String,
    pub cert_post_quantum: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_days_to_expiry: Option<i64>,
    pub cert_issuer: String,
    pub latency_ms: u64,
    pub measured_at: String,
}

/// All rounds for one endpoint, reduced to what the report needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSummary {
    pub host: String,
    pub port: u16,
    pub category: String,
    pub rounds: u32,
    pub successful_rounds: u32,
    pub hybrid_rounds: u32,
    /// True only when every successful round negotiated a hybrid group.
    pub hybrid: bool,
    pub key_exchange: String,
    pub tls_version: String,
    pub cipher_suite: String,
    pub cert_key: String,
    pub cert_signature: String,
    pub cert_post_quantum: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_days_to_expiry: Option<i64>,
    pub cert_issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl HostSummary {
    pub fn reachable(&self) -> bool {
        self.successful_rounds > 0
    }
}

/// Readiness per category.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CategoryRow {
    pub category: String,
    pub hosts: usize,
    pub reachable: usize,
    pub hybrid: usize,
    pub post_quantum_certificates: usize,
}

/// Reduce measurements to one summary per endpoint, ordered by category,
/// host and port.
pub fn summarize(measurements: &[Measurement]) -> Vec<HostSummary> {
    let mut groups: BTreeMap<(String, String, u16), Vec<&Measurement>> = BTreeMap::new();
    for m in measurements {
        groups
            .entry((m.category.clone(), m.host.clone(), m.port))
            .or_default()
            .push(m);
    }
    groups
        .into_iter()
        .map(|((category, host, port), ms)| {
            let ok: Vec<&&Measurement> = ms.iter().filter(|m| m.status == Status::Ok).collect();
            let hybrid_rounds = ok.iter().filter(|m| m.hybrid_pq).count() as u32;
            // When not every round was hybrid, describe a classic round: that
            // is the group the verdict is about.
            let first = ok.iter().find(|m| !m.hybrid_pq).or_else(|| ok.first());
            let last_error = ms.iter().rev().find_map(|m| m.error.clone());
            HostSummary {
                host,
                port,
                category,
                rounds: ms.len() as u32,
                successful_rounds: ok.len() as u32,
                hybrid_rounds,
                hybrid: !ok.is_empty() && hybrid_rounds as usize == ok.len(),
                key_exchange: first.map(|m| m.key_exchange.clone()).unwrap_or_default(),
                tls_version: first.map(|m| m.tls_version.clone()).unwrap_or_default(),
                cipher_suite: first.map(|m| m.cipher_suite.clone()).unwrap_or_default(),
                cert_key: first.map(|m| m.cert_key.clone()).unwrap_or_default(),
                cert_signature: first.map(|m| m.cert_signature.clone()).unwrap_or_default(),
                cert_post_quantum: !ok.is_empty() && ok.iter().all(|m| m.cert_post_quantum),
                cert_days_to_expiry: first.and_then(|m| m.cert_days_to_expiry),
                cert_issuer: first.map(|m| m.cert_issuer.clone()).unwrap_or_default(),
                error: if ok.is_empty() { last_error } else { None },
            }
        })
        .collect()
}

/// Readiness table per category.
pub fn category_rows(summaries: &[HostSummary]) -> Vec<CategoryRow> {
    let mut rows: BTreeMap<&str, CategoryRow> = BTreeMap::new();
    for s in summaries {
        let r = rows.entry(&s.category).or_insert_with(|| CategoryRow {
            category: s.category.clone(),
            hosts: 0,
            reachable: 0,
            hybrid: 0,
            post_quantum_certificates: 0,
        });
        r.hosts += 1;
        if s.reachable() {
            r.reachable += 1;
            r.hybrid += usize::from(s.hybrid);
            r.post_quantum_certificates += usize::from(s.cert_post_quantum);
        }
    }
    rows.into_values().collect()
}

fn finding(rule: &str, s: &HostSummary, evidence: String) -> Finding {
    let mut f = catalog::expect(rule).finding(evidence);
    f.host = Some(s.host.clone());
    f.port = Some(s.port);
    // The probe measured the asset: record the negotiated group, or the
    // certificate key for certificate findings. A group in the algorithm
    // catalog brings its classification (X25519, secp256r1 as ECDH P-256).
    let primitive = f.asset.as_ref().map(|a| a.primitive);
    let measured = match primitive {
        Some(Primitive::KeyEstablishment) => &s.key_exchange,
        Some(Primitive::Certificate) => &s.cert_key,
        _ => "",
    };
    let group = match primitive {
        Some(Primitive::KeyEstablishment) => {
            algorithms::lookup(measured, Primitive::KeyEstablishment)
        }
        _ => None,
    };
    if let Some(a) = group {
        a.apply(&mut f);
    } else if let Some(asset) = f.asset.as_mut()
        && !measured.is_empty()
    {
        asset.algorithm = Some(measured.to_string());
    }
    f
}

/// Findings derived from the summaries.
pub fn findings(summaries: &[HostSummary]) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in summaries {
        if !s.reachable() {
            let e = s
                .error
                .clone()
                .unwrap_or_else(|| "no successful handshake".into());
            out.push(finding("tls-unreachable", s, e));
            continue;
        }
        if s.hybrid {
            out.push(finding(
                "tls-hybrid-kex",
                s,
                format!(
                    "{} in {} of {} rounds ({})",
                    s.key_exchange, s.hybrid_rounds, s.successful_rounds, s.tls_version
                ),
            ));
        } else if s.hybrid_rounds > 0 {
            out.push(finding(
                "tls-no-hybrid-kex",
                s,
                format!(
                    "hybrid in only {} of {} rounds; also negotiated {} ({})",
                    s.hybrid_rounds, s.successful_rounds, s.key_exchange, s.tls_version
                ),
            ));
        } else {
            out.push(finding(
                "tls-no-hybrid-kex",
                s,
                format!("negotiated {} ({})", s.key_exchange, s.tls_version),
            ));
        }
        if let Some(days) = s.cert_days_to_expiry
            && days <= EXPIRY_WARNING_DAYS
        {
            out.push(finding(
                "tls-certificate-expiring",
                s,
                format!("certificate expires in {days} days ({})", s.cert_key),
            ));
        }
    }
    crate::fingerprint::assign(&mut out);
    crate::scan::sort_findings(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn m(host: &str, round: u32, ok: bool, kx: &str) -> Measurement {
        Measurement {
            round,
            host: host.into(),
            port: 443,
            category: "web".into(),
            status: if ok { Status::Ok } else { Status::Error },
            error: (!ok).then(|| "tcp: connection refused".to_string()),
            key_exchange: kx.into(),
            hybrid_pq: kx.contains("MLKEM"),
            tls_version: if ok { "TLS 1.3".into() } else { String::new() },
            cert_days_to_expiry: ok.then_some(90),
            ..Measurement::default()
        }
    }

    #[test]
    fn hybrid_requires_every_successful_round() {
        let s = summarize(&[
            m("a.example", 1, true, "X25519MLKEM768"),
            m("a.example", 2, true, "X25519MLKEM768"),
            m("b.example", 1, true, "X25519MLKEM768"),
            m("b.example", 2, true, "X25519"),
            m("c.example", 1, true, "X25519MLKEM768"),
            m("c.example", 2, false, ""),
        ]);
        let by = |h: &str| s.iter().find(|x| x.host == h).unwrap();
        assert!(by("a.example").hybrid);
        assert!(!by("b.example").hybrid);
        assert_eq!(by("b.example").key_exchange, "X25519");
        let f = findings(&s);
        let b = f
            .iter()
            .find(|x| x.host.as_deref() == Some("b.example"))
            .unwrap();
        assert_eq!(b.rule, "tls-no-hybrid-kex");
        assert!(
            b.evidence
                .contains("1 of 2 rounds; also negotiated X25519 "),
            "{}",
            b.evidence
        );
        assert!(
            by("c.example").hybrid,
            "a failed round does not count against"
        );
    }

    #[test]
    fn findings_per_state() {
        let mut ms = vec![
            m("hyb.example", 1, true, "X25519MLKEM768"),
            m("cls.example", 1, true, "X25519"),
            m("down.example", 1, false, ""),
        ];
        ms[1].cert_days_to_expiry = Some(7);
        let f = findings(&summarize(&ms));
        let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
        assert!(rules.contains(&"tls-hybrid-kex"));
        assert!(rules.contains(&"tls-no-hybrid-kex"));
        assert!(rules.contains(&"tls-certificate-expiring"));
        assert!(rules.contains(&"tls-unreachable"));
        assert_eq!(f[0].rule, "tls-no-hybrid-kex");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].location(), "cls.example:443");

        // The measured group becomes the asset; the probe is high confidence.
        let algo = |rule: &str| {
            f.iter()
                .find(|x| x.rule == rule)
                .and_then(|x| x.asset.as_ref())
                .and_then(|a| a.algorithm.clone())
        };
        assert_eq!(algo("tls-no-hybrid-kex").as_deref(), Some("X25519"));
        assert_eq!(algo("tls-hybrid-kex").as_deref(), Some("X25519MLKEM768"));
        let hyb = f.iter().find(|x| x.rule == "tls-hybrid-kex").unwrap();
        assert_eq!(
            hyb.quantum_status,
            Some(crate::model::QuantumStatus::Hybrid)
        );
        assert_eq!(hyb.confidence, crate::model::Confidence::High);
        assert_eq!(hyb.detection, crate::model::Detection::Network);
        assert!(
            hyb.context.is_none(),
            "context applies to static findings only"
        );
        let down = f.iter().find(|x| x.rule == "tls-unreachable").unwrap();
        assert!(down.asset.is_none());
    }

    #[test]
    fn category_table() {
        let rows = category_rows(&summarize(&[
            m("a.example", 1, true, "X25519MLKEM768"),
            m("b.example", 1, true, "X25519"),
            m("c.example", 1, false, ""),
        ]));
        assert_eq!(
            rows,
            vec![CategoryRow {
                category: "web".into(),
                hosts: 3,
                reachable: 2,
                hybrid: 1,
                post_quantum_certificates: 0,
            }]
        );
    }
}
