// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Live SSH probe behind `scoras-pqc ssh`. It reads the server's
//! identification string and the name-lists of its `SSH_MSG_KEXINIT`
//! (RFC 4253, sections 4.2 and 7.1), then closes the connection: no key
//! exchange is started, nothing is authenticated and no cryptography is
//! implemented here. The algorithms a server offers are classified with the
//! algorithm catalog.

pub mod probe;

use serde::Serialize;

pub use crate::tls::Status;
pub use crate::tls::targets;

use crate::algorithms::{self, Resolved};
use crate::catalog;
use crate::model::{ClassicalStatus, Finding, Primitive, QuantumStatus};

/// One algorithm name from a name-list, with what the catalog knows about it.
/// A name the catalog does not know is listed without a classification.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Offered {
    /// The name as the server sent it (`curve25519-sha256`).
    pub name: String,
    /// Catalog name of the algorithm (`X25519`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Parameter the spelling fixes (`P-256`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantum_status: Option<QuantumStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classical_status: Option<ClassicalStatus>,
}

impl Offered {
    fn new(name: &str, resolved: Option<Resolved>) -> Offered {
        let mut o = Offered {
            name: name.to_string(),
            ..Offered::default()
        };
        if let Some(r) = resolved {
            o.algorithm = Some(r.algorithm.name.clone());
            o.parameter = r.parameter.map(str::to_string);
            o.quantum_status = r.algorithm.quantum;
            o.classical_status = r.algorithm.classical;
        }
        o
    }

    /// Hybrid post-quantum: the catalog classifies the algorithm as hybrid.
    pub fn is_hybrid(&self) -> bool {
        self.quantum_status == Some(QuantumStatus::Hybrid)
    }
}

/// What one probe of one endpoint saw.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Observation {
    pub category: String,
    pub host: String,
    pub port: u16,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Protocol version of the identification string (`2.0`).
    pub protocol_version: String,
    /// Software and comments of the identification string, as sent.
    pub software: String,
    /// Key exchange algorithms offered, in the server's order of preference.
    pub kex: Vec<Offered>,
    /// Host key (signature) algorithms offered.
    pub host_key: Vec<Offered>,
    /// Ciphers offered, both directions, each name once.
    pub encryption: Vec<Offered>,
    /// The first key exchange algorithm offered.
    pub preferred_kex: String,
    /// True when the server offers at least one hybrid post-quantum key exchange.
    pub hybrid: bool,
    pub latency_ms: u64,
    pub measured_at: String,
}

impl Observation {
    pub fn reachable(&self) -> bool {
        self.status == Status::Ok
    }

    /// Hybrid key exchange algorithms offered, in order.
    pub fn hybrid_kex(&self) -> impl Iterator<Item = &Offered> {
        self.kex.iter().filter(|k| k.is_hybrid())
    }
}

/// Names that signal protocol extensions rather than name an algorithm:
/// `ext-info-c` and `ext-info-s` (RFC 8308) and the strict key exchange
/// markers some servers add. They are left out of the key exchange list.
pub fn is_signalling(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

fn key_exchange(name: &str) -> Option<Resolved> {
    let kx = Primitive::KeyEstablishment;
    if let Some(r) = algorithms::lookup(name, kx) {
        return Some(r);
    }
    let base = name.split('@').next().unwrap_or(name);
    if base.starts_with("curve25519-sha256") {
        algorithms::lookup("X25519", kx)
    } else if base.starts_with("curve448-sha512") {
        algorithms::lookup("X448", kx)
    } else if base.starts_with("diffie-hellman-group") {
        algorithms::lookup("DH", kx)
    } else {
        algorithms::lookup(base, kx)
    }
}

fn host_key(name: &str) -> Option<Resolved> {
    let sig = Primitive::Signature;
    // Certificates (`-cert-v01@openssh.com`) and security-key types
    // (a `sk-` prefix and an `@openssh.com` suffix) use the algorithm of
    // the key they wrap.
    let base = name
        .strip_suffix("-cert-v01@openssh.com")
        .or_else(|| name.strip_suffix("@openssh.com"))
        .unwrap_or(name);
    let base = base.strip_prefix("sk-").unwrap_or(base);
    if let Some(r) = algorithms::lookup(base, sig) {
        return Some(r);
    }
    // RFC 8332: RSA signatures with SHA-256 or SHA-512.
    match base {
        "rsa-sha2-256" => algorithms::lookup("RS256", sig),
        "rsa-sha2-512" => algorithms::lookup("RS512", sig),
        _ => None,
    }
}

fn cipher(name: &str) -> Option<Resolved> {
    let c = Primitive::Cipher;
    let base = name.strip_suffix("@openssh.com").unwrap_or(name);
    if base == "chacha20-poly1305" {
        return algorithms::lookup("ChaCha20-Poly1305", c);
    }
    if let Some(rest) = base.strip_prefix("aes")
        && let Some((bits, mode)) = rest.split_once('-')
        && matches!(bits, "128" | "192" | "256")
        && matches!(mode, "ctr" | "cbc" | "gcm")
    {
        return algorithms::lookup(&format!("AES-{bits}-{}", mode.to_ascii_uppercase()), c);
    }
    match base {
        "3des-cbc" => algorithms::lookup("3DES", c),
        "arcfour" | "arcfour128" | "arcfour256" => algorithms::lookup("RC4", c),
        "blowfish-cbc" => algorithms::lookup("Blowfish", c),
        _ => None,
    }
}

/// Classify the key exchange names of a KEXINIT, leaving out signalling names.
pub fn classify_kex(names: &[String]) -> Vec<Offered> {
    names
        .iter()
        .filter(|n| !is_signalling(n))
        .map(|n| Offered::new(n, key_exchange(n)))
        .collect()
}

/// Classify host key algorithm names.
pub fn classify_host_keys(names: &[String]) -> Vec<Offered> {
    names.iter().map(|n| Offered::new(n, host_key(n))).collect()
}

/// Classify cipher names; a name offered in both directions appears once.
pub fn classify_ciphers(names: &[String]) -> Vec<Offered> {
    let mut seen = std::collections::HashSet::new();
    names
        .iter()
        .filter(|n| seen.insert(n.as_str()))
        .map(|n| Offered::new(n, cipher(n)))
        .collect()
}

fn finding(rule: &str, o: &Observation, evidence: String) -> Finding {
    let mut f = catalog::expect(rule).finding(evidence);
    f.host = Some(o.host.clone());
    f.port = Some(o.port);
    f
}

/// Give a finding the classification of a key exchange the probe saw.
fn apply(f: &mut Finding, name: &str) {
    if let Some(r) = key_exchange(name) {
        r.apply(f);
    }
}

fn software(o: &Observation) -> String {
    if o.software.is_empty() {
        String::new()
    } else {
        format!(" ({})", o.software)
    }
}

/// Findings derived from the observations.
pub fn findings(observations: &[Observation]) -> Vec<Finding> {
    let mut out = Vec::new();
    for o in observations {
        if !o.reachable() {
            let e = o
                .error
                .clone()
                .unwrap_or_else(|| "no key exchange list received".into());
            out.push(finding("ssh-unreachable", o, e));
            continue;
        }
        if let Some(first) = o.hybrid_kex().next() {
            let position = o.kex.iter().position(|k| k.is_hybrid()).unwrap_or(0) + 1;
            let mut f = finding(
                "ssh-hybrid-kex",
                o,
                format!(
                    "offers {} (position {position} of {} key exchange algorithms){}",
                    first.name,
                    o.kex.len(),
                    software(o)
                ),
            );
            apply(&mut f, &first.name);
            out.push(f);
        } else {
            let mut f = finding(
                "ssh-no-hybrid-kex",
                o,
                format!(
                    "offers {} key exchange algorithms, none hybrid; preferred {}{}",
                    o.kex.len(),
                    o.preferred_kex,
                    software(o)
                ),
            );
            apply(&mut f, &o.preferred_kex);
            out.push(f);
        }
    }
    crate::fingerprint::assign(&mut out);
    crate::scan::sort_findings(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn key_exchange_names() {
        let k = classify_kex(&names(&[
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256@libssh.org",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group15-sha512",
            "ecdh-sha2-nistp521",
            "ext-info-c",
            "kex-strict-c-v00@openssh.com",
            "unheard-of-sha1",
        ]));
        let alg = |i: usize| k[i].algorithm.as_deref();
        assert_eq!(k.len(), 8, "signalling names are left out");
        assert_eq!(alg(0), Some("mlkem768x25519-sha256"));
        assert!(k[0].is_hybrid() && k[1].is_hybrid() && k[2].is_hybrid());
        assert_eq!(alg(2), Some("sntrup761x25519-sha512"));
        assert_eq!(alg(3), Some("X25519"));
        assert_eq!(alg(4), Some("DH"));
        assert_eq!(alg(5), Some("DH"));
        assert_eq!(k[6].parameter.as_deref(), Some("P-521"));
        assert!(k[7].algorithm.is_none() && !k[7].is_hybrid());
    }

    #[test]
    fn host_key_names() {
        let k = classify_host_keys(&names(&[
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "rsa-sha2-256",
            "rsa-sha2-512-cert-v01@openssh.com",
            "ssh-rsa",
            "ssh-dss",
            "ecdsa-sha2-nistp384",
            "ssh-mystery",
        ]));
        let alg = |i: usize| (k[i].algorithm.as_deref(), k[i].parameter.as_deref());
        assert_eq!(alg(0), (Some("EdDSA"), Some("Ed25519")));
        assert_eq!(alg(1), (Some("EdDSA"), Some("Ed25519")));
        assert_eq!(alg(2), (Some("EdDSA"), Some("Ed25519")));
        assert_eq!(alg(3), (Some("ECDSA"), Some("P-256")));
        assert_eq!(alg(4).0, Some("RSA"));
        assert_eq!(alg(5).0, Some("RSA"));
        assert_eq!(alg(6), (Some("RSA"), None));
        assert_eq!(alg(7).0, Some("DSA"));
        assert_eq!(alg(8), (Some("ECDSA"), Some("P-384")));
        assert_eq!(alg(9), (None, None));
    }

    #[test]
    fn cipher_names() {
        let k = classify_ciphers(&names(&[
            "aes128-ctr",
            "aes256-gcm@openssh.com",
            "aes192-cbc",
            "chacha20-poly1305@openssh.com",
            "3des-cbc",
            "arcfour",
            "blowfish-cbc",
            "aes128-ctr",
            "none",
        ]));
        assert_eq!(k.len(), 8, "a repeated name appears once");
        let alg = |i: usize| k[i].algorithm.as_deref();
        assert_eq!(alg(0), Some("AES-128"));
        assert_eq!(k[0].parameter.as_deref(), Some("CTR"));
        assert_eq!(alg(1), Some("AES-256"));
        assert_eq!(alg(2), Some("AES-192"));
        assert_eq!(alg(3), Some("ChaCha20-Poly1305"));
        assert_eq!(alg(4), Some("3DES"));
        assert_eq!(alg(5), Some("RC4"));
        assert_eq!(alg(6), Some("Blowfish"));
        assert_eq!(alg(7), None);
    }
}
