// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! CSV output (RFC 4180 quoting). Text cells that a spreadsheet would treat as
//! a formula are prefixed with `'`, because evidence comes from the scanned
//! code and must not execute when the report is opened (CSV injection).

use crate::model::Finding;
use crate::ssh::{Observation, Offered};
use crate::tls::{Measurement, Status};

/// Neutralize spreadsheet formulas in a text cell.
pub fn safe_cell(s: &str) -> String {
    match s.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{s}"),
        _ => s.to_string(),
    }
}

fn finish(w: csv::Writer<Vec<u8>>) -> std::io::Result<String> {
    let bytes = w
        .into_inner()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    String::from_utf8(bytes).map_err(std::io::Error::other)
}

/// `findings.csv`: one row per finding. New columns are only ever appended,
/// so spreadsheets that read by position keep working.
pub fn findings(findings: &[Finding]) -> std::io::Result<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record([
        "severity",
        "category",
        "rule",
        "cwe",
        "file",
        "line",
        "host",
        "port",
        "evidence",
        "confidence",
        "family",
        "context",
        "primitive",
        "algorithm",
        "quantum_status",
        "classical_status",
        "fingerprint",
        "usage",
    ])?;
    for f in findings {
        let cwe = crate::catalog::rule(&f.rule)
            .and_then(|m| m.cwe)
            .unwrap_or("");
        w.write_record([
            f.severity.as_str().to_string(),
            f.category.as_str().to_string(),
            f.rule.clone(),
            cwe.to_string(),
            safe_cell(f.file.as_deref().unwrap_or("")),
            f.line.map(|l| l.to_string()).unwrap_or_default(),
            safe_cell(f.host.as_deref().unwrap_or("")),
            f.port.map(|p| p.to_string()).unwrap_or_default(),
            safe_cell(&f.evidence),
            f.confidence.as_str().to_string(),
            f.family.clone(),
            f.context.map(|c| c.as_str()).unwrap_or("").to_string(),
            f.asset
                .as_ref()
                .map(|a| a.primitive.as_str())
                .unwrap_or("")
                .to_string(),
            safe_cell(
                f.asset
                    .as_ref()
                    .and_then(|a| a.algorithm.as_deref())
                    .unwrap_or(""),
            ),
            f.quantum_status
                .map(|q| q.as_str())
                .unwrap_or("")
                .to_string(),
            f.classical_status
                .map(|c| c.as_str())
                .unwrap_or("")
                .to_string(),
            f.fingerprint.clone(),
            f.usage.map(|u| u.as_str()).unwrap_or("").to_string(),
        ])?;
    }
    finish(w)
}

/// `tls-measurements.csv`: one row per handshake.
pub fn measurements(ms: &[Measurement]) -> std::io::Result<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record([
        "round",
        "category",
        "host",
        "port",
        "status",
        "error",
        "tls_version",
        "cipher_suite",
        "key_exchange",
        "hybrid_pq",
        "cert_key",
        "cert_signature",
        "cert_post_quantum",
        "cert_days_to_expiry",
        "cert_issuer",
        "latency_ms",
        "measured_at",
    ])?;
    for m in ms {
        w.write_record([
            m.round.to_string(),
            safe_cell(&m.category),
            safe_cell(&m.host),
            m.port.to_string(),
            match m.status {
                Status::Ok => "ok".into(),
                Status::Error => "error".into(),
            },
            safe_cell(m.error.as_deref().unwrap_or("")),
            m.tls_version.clone(),
            m.cipher_suite.clone(),
            m.key_exchange.clone(),
            m.hybrid_pq.to_string(),
            m.cert_key.clone(),
            m.cert_signature.clone(),
            m.cert_post_quantum.to_string(),
            m.cert_days_to_expiry
                .map(|d| d.to_string())
                .unwrap_or_default(),
            safe_cell(&m.cert_issuer),
            m.latency_ms.to_string(),
            m.measured_at.clone(),
        ])?;
    }
    finish(w)
}

fn names(items: &[Offered]) -> String {
    items
        .iter()
        .map(|i| i.name.as_str())
        .collect::<Vec<_>>()
        .join(";")
}

/// `ssh-endpoints.csv`: one row per endpoint. Algorithm lists are joined
/// with `;`, in the server's order of preference.
pub fn ssh_endpoints(observations: &[Observation]) -> std::io::Result<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record([
        "category",
        "host",
        "port",
        "status",
        "error",
        "protocol_version",
        "software",
        "preferred_kex",
        "hybrid",
        "hybrid_kex",
        "kex_algorithms",
        "host_key_algorithms",
        "encryption_algorithms",
        "latency_ms",
        "measured_at",
    ])?;
    for o in observations {
        let hybrid: Vec<&str> = o.hybrid_kex().map(|k| k.name.as_str()).collect();
        w.write_record([
            safe_cell(&o.category),
            safe_cell(&o.host),
            o.port.to_string(),
            match o.status {
                Status::Ok => "ok".into(),
                Status::Error => "error".into(),
            },
            safe_cell(o.error.as_deref().unwrap_or("")),
            o.protocol_version.clone(),
            safe_cell(&o.software),
            o.preferred_kex.clone(),
            o.hybrid.to_string(),
            hybrid.join(";"),
            names(&o.kex),
            names(&o.host_key),
            names(&o.encryption),
            o.latency_ms.to_string(),
            o.measured_at.clone(),
        ])?;
    }
    finish(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formulas_are_neutralized() {
        assert_eq!(safe_cell("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")");
        assert_eq!(safe_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(safe_cell("plain"), "plain");
    }

    #[test]
    fn quoting_and_columns() {
        let mut f =
            crate::catalog::expect("rsa").finding("key = RSA.generate(2048) # \"x\"".into());
        f.file = Some("a,b.py".into());
        f.line = Some(3);
        f.context = Some(crate::model::Context::Production);
        let out = findings(&[f]).unwrap();
        let mut lines = out.lines();
        assert_eq!(
            lines.next().unwrap(),
            "severity,category,rule,cwe,file,line,host,port,evidence,confidence,family,context,primitive,algorithm,quantum_status,classical_status,fingerprint,usage"
        );
        assert_eq!(
            lines.next().unwrap(),
            "high,quantum-vulnerable,rsa,CWE-327,\"a,b.py\",3,,,\"key = RSA.generate(2048) # \"\"x\"\"\",medium,pqc.key-establishment,production,key-establishment,RSA,vulnerable,,,"
        );
    }
}
