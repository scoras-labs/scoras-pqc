// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Names of the key, signature and curve OIDs that certificates and keys
//! carry. Sources: RFC 3279, RFC 4055, RFC 5480, RFC 5758 and RFC 8410 for
//! the classical algorithms, and the NIST Computer Security Objects
//! Register for ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

use super::Key;

/// Key and signature algorithms, by OID.
const ALGORITHMS: &[(&str, &str)] = &[
    ("1.2.840.113549.1.1.1", "RSA"),
    ("1.2.840.113549.1.1.4", "RSA-MD5"),
    ("1.2.840.113549.1.1.5", "RSA-SHA1"),
    ("1.2.840.113549.1.1.7", "RSA-OAEP"),
    ("1.2.840.113549.1.1.10", "RSA-PSS"),
    ("1.2.840.113549.1.1.11", "RSA-SHA256"),
    ("1.2.840.113549.1.1.12", "RSA-SHA384"),
    ("1.2.840.113549.1.1.13", "RSA-SHA512"),
    ("1.2.840.113549.1.1.14", "RSA-SHA224"),
    ("1.2.840.10045.2.1", "EC"),
    ("1.2.840.10045.4.1", "ECDSA-SHA1"),
    ("1.2.840.10045.4.3.1", "ECDSA-SHA224"),
    ("1.2.840.10045.4.3.2", "ECDSA-SHA256"),
    ("1.2.840.10045.4.3.3", "ECDSA-SHA384"),
    ("1.2.840.10045.4.3.4", "ECDSA-SHA512"),
    ("1.2.840.10040.4.1", "DSA"),
    ("1.2.840.10040.4.3", "DSA-SHA1"),
    ("2.16.840.1.101.3.4.3.1", "DSA-SHA224"),
    ("2.16.840.1.101.3.4.3.2", "DSA-SHA256"),
    ("1.2.840.10046.2.1", "DH"),
    ("1.2.840.113549.1.3.1", "DH"),
    ("1.3.101.110", "X25519"),
    ("1.3.101.111", "X448"),
    ("1.3.101.112", "Ed25519"),
    ("1.3.101.113", "Ed448"),
    // ML-DSA (FIPS 204)
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
    // SLH-DSA (FIPS 205), pure variants
    ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
    ("2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f"),
    ("2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s"),
    ("2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f"),
    ("2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s"),
    ("2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f"),
    ("2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s"),
    ("2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f"),
    ("2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s"),
    ("2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f"),
    ("2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s"),
    ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f"),
    // ML-KEM (FIPS 203)
    ("2.16.840.1.101.3.4.4.1", "ML-KEM-512"),
    ("2.16.840.1.101.3.4.4.2", "ML-KEM-768"),
    ("2.16.840.1.101.3.4.4.3", "ML-KEM-1024"),
];

/// Named elliptic curves, by OID, as the catalog writes them.
const CURVES: &[(&str, &str)] = &[
    ("1.2.840.10045.3.1.7", "P-256"),
    ("1.3.132.0.34", "P-384"),
    ("1.3.132.0.35", "P-521"),
    ("1.3.132.0.33", "P-224"),
    ("1.3.132.0.10", "secp256k1"),
    ("1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1"),
    ("1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1"),
    ("1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1"),
];

fn lookup(table: &[(&str, &'static str)], oid: &str) -> Option<&'static str> {
    table.iter().find(|(o, _)| *o == oid).map(|(_, n)| *n)
}

/// Name of a key or signature algorithm OID; the OID itself when unknown.
pub fn algorithm_name(oid: &str) -> String {
    lookup(ALGORITHMS, oid).map_or_else(|| oid.to_string(), str::to_string)
}

/// Name of a curve OID; the OID itself when unknown.
pub fn curve_name(oid: &str) -> String {
    lookup(CURVES, oid).map_or_else(|| oid.to_string(), str::to_string)
}

/// A post-quantum parameter set by name (`ML-DSA-65`), as a static string.
pub fn post_quantum(name: &str) -> Option<&'static str> {
    ALGORITHMS
        .iter()
        .map(|(_, n)| *n)
        .find(|n| *n == name && is_post_quantum(n))
}

/// ML-KEM, ML-DSA or SLH-DSA.
pub fn is_post_quantum(name: &str) -> bool {
    name.starts_with("ML-KEM") || name.starts_with("ML-DSA") || name.starts_with("SLH-DSA")
}

/// A key algorithm that needs nothing but its OID.
pub(super) fn key_by_oid(oid: &str) -> Option<Key> {
    Some(match lookup(ALGORITHMS, oid)? {
        "X25519" => Key::X25519,
        "X448" => Key::X448,
        "Ed25519" => Key::Ed25519,
        "Ed448" => Key::Ed448,
        name if is_post_quantum(name) => Key::PostQuantum(name),
        _ => return None,
    })
}

/// The key family a signature algorithm needs (`RSA-SHA256` is RSA).
pub fn signature_key(name: &str) -> Option<Key> {
    Some(if name.starts_with("RSA") {
        Key::Rsa(None)
    } else if name.starts_with("ECDSA") {
        Key::Ec(None)
    } else if name.starts_with("DSA") {
        Key::Dsa(None)
    } else if name == "Ed25519" {
        Key::Ed25519
    } else if name == "Ed448" {
        Key::Ed448
    } else {
        Key::PostQuantum(post_quantum(name)?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(algorithm_name("1.3.101.112"), "Ed25519");
        assert_eq!(algorithm_name("2.16.840.1.101.3.4.3.18"), "ML-DSA-65");
        assert_eq!(algorithm_name("2.16.840.1.101.3.4.4.2"), "ML-KEM-768");
        assert_eq!(algorithm_name("9.9.9"), "9.9.9");
        assert_eq!(curve_name("1.3.132.0.34"), "P-384");
        assert_eq!(curve_name("1.2.3"), "1.2.3");
    }

    #[test]
    fn signature_families() {
        assert_eq!(signature_key("RSA-SHA256"), Some(Key::Rsa(None)));
        assert_eq!(signature_key("ECDSA-SHA384"), Some(Key::Ec(None)));
        assert_eq!(signature_key("DSA-SHA1"), Some(Key::Dsa(None)));
        assert_eq!(
            signature_key("ML-DSA-87"),
            Some(Key::PostQuantum("ML-DSA-87"))
        );
        assert_eq!(signature_key("1.2.3.4"), None);
        assert_eq!(post_quantum("ML-KEM-1024"), Some("ML-KEM-1024"));
        assert_eq!(post_quantum("RSA"), None);
    }

    #[test]
    fn oids_are_unique_and_well_formed() {
        for table in [ALGORITHMS, CURVES] {
            for (i, (oid, _)) in table.iter().enumerate() {
                assert!(
                    oid.split('.')
                        .all(|a| !a.is_empty() && a.parse::<u64>().is_ok()),
                    "{oid}"
                );
                assert!(
                    table[i + 1..].iter().all(|(o, _)| o != oid),
                    "duplicate {oid}"
                );
            }
        }
    }
}
