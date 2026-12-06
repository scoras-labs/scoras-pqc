// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Describe the leaf certificate an endpoint presents: key type, signature
//! algorithm, post-quantum status, days to expiry and issuer. Parsing only;
//! verification is done by rustls during the handshake.

use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// What the report shows about a certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertInfo {
    pub key: String,
    pub signature: String,
    pub post_quantum: bool,
    pub days_to_expiry: Option<i64>,
    pub issuer: String,
}

/// Human name of a signature or key algorithm OID.
pub fn algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.5" => "RSA-SHA1",
        "1.2.840.113549.1.1.11" => "RSA-SHA256",
        "1.2.840.113549.1.1.12" => "RSA-SHA384",
        "1.2.840.113549.1.1.13" => "RSA-SHA512",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        // ML-DSA (FIPS 204)
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        // SLH-DSA (FIPS 205), pure variants
        "2.16.840.1.101.3.4.3.20" => "SLH-DSA-SHA2-128s",
        "2.16.840.1.101.3.4.3.21" => "SLH-DSA-SHA2-128f",
        "2.16.840.1.101.3.4.3.22" => "SLH-DSA-SHA2-192s",
        "2.16.840.1.101.3.4.3.23" => "SLH-DSA-SHA2-192f",
        "2.16.840.1.101.3.4.3.24" => "SLH-DSA-SHA2-256s",
        "2.16.840.1.101.3.4.3.25" => "SLH-DSA-SHA2-256f",
        "2.16.840.1.101.3.4.3.26" => "SLH-DSA-SHAKE-128s",
        "2.16.840.1.101.3.4.3.27" => "SLH-DSA-SHAKE-128f",
        "2.16.840.1.101.3.4.3.28" => "SLH-DSA-SHAKE-192s",
        "2.16.840.1.101.3.4.3.29" => "SLH-DSA-SHAKE-192f",
        "2.16.840.1.101.3.4.3.30" => "SLH-DSA-SHAKE-256s",
        "2.16.840.1.101.3.4.3.31" => "SLH-DSA-SHAKE-256f",
        other => return other.to_string(),
    }
    .to_string()
}

fn curve_name(oid: &str) -> String {
    match oid {
        "1.2.840.10045.3.1.7" => "ECDSA P-256".into(),
        "1.3.132.0.34" => "ECDSA P-384".into(),
        "1.3.132.0.35" => "ECDSA P-521".into(),
        other => format!("ECDSA {other}"),
    }
}

fn is_post_quantum(name: &str) -> bool {
    name.starts_with("ML-DSA") || name.starts_with("SLH-DSA")
}

/// Describe a DER certificate. `now_unix` is the reference time for expiry.
pub fn describe(der: &[u8], now_unix: i64) -> CertInfo {
    let Ok((_, cert)) = parse_x509_certificate(der) else {
        return CertInfo {
            key: "unparseable certificate".into(),
            ..CertInfo::default()
        };
    };
    let spki = cert.public_key();
    let key = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => format!("RSA-{}", rsa.key_size()),
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_default();
            curve_name(&curve)
        }
        _ => algorithm_name(&spki.algorithm.algorithm.to_id_string()),
    };
    let signature = algorithm_name(&cert.signature_algorithm.algorithm.to_id_string());
    let post_quantum = is_post_quantum(&key) || is_post_quantum(&signature);
    let days_to_expiry =
        Some((cert.validity().not_after.timestamp() - now_unix).div_euclid(86_400));
    let issuer = cert
        .issuer()
        .iter_organization()
        .next()
        .and_then(|o| o.as_str().ok())
        .unwrap_or("")
        .to_string();
    CertInfo {
        key,
        signature,
        post_quantum,
        days_to_expiry,
        issuer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(algorithm_name("1.3.101.112"), "Ed25519");
        assert_eq!(algorithm_name("2.16.840.1.101.3.4.3.18"), "ML-DSA-65");
        assert_eq!(algorithm_name("9.9.9"), "9.9.9");
        assert!(is_post_quantum("ML-DSA-87"));
        assert!(is_post_quantum("SLH-DSA-SHA2-128s"));
        assert!(!is_post_quantum("ECDSA-SHA256"));
    }

    #[test]
    fn garbage_is_reported_not_panicked() {
        let info = describe(b"not a certificate", 0);
        assert_eq!(info.key, "unparseable certificate");
        assert!(!info.post_quantum);
    }
}
