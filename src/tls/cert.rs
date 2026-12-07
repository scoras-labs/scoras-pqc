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

pub use crate::keys::oid::algorithm_name;
use crate::keys::oid::{curve_name, is_post_quantum};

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
            format!("ECDSA {}", curve_name(&curve))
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
