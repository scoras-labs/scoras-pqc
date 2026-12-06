// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Shared finding model used by `scan`, `tls` and every output format.

use serde::{Deserialize, Serialize};

/// Migration priority of a finding.
///
/// Severity expresses how urgently a finding should be addressed in a
/// post-quantum migration plan. It is not a measure of exploitability today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// All severities, most urgent first.
    pub const ALL: [Severity; 4] = [Self::High, Self::Medium, Self::Low, Self::Info];

    /// Sort key: 0 is the most urgent.
    pub fn rank(self) -> u8 {
        match self {
            Self::High => 0,
            Self::Medium => 1,
            Self::Low => 2,
            Self::Info => 3,
        }
    }

    /// Stable lowercase identifier (`high`, `medium`, `low`, `info`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    /// True when `self` is at least as urgent as `threshold`.
    pub fn meets(self, threshold: Severity) -> bool {
        self.rank() <= threshold.rank()
    }
}

/// Finding category. Each category groups rules with the same remediation path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// Classic public-key cryptography broken by a quantum computer (RSA, ECC, DH).
    QuantumVulnerable,
    /// Credentials, tokens or private keys written in code or configuration.
    Secret,
    /// Fixed keys, nonces, IVs or seeds embedded in code.
    HardcodedKey,
    /// A secret found in a test path: still worth removing, lower priority.
    SecretInTest,
    /// Broken or legacy algorithms (RC4, DES, 3DES, ECB, MD5, SHA-1).
    WeakAlgorithm,
    /// CBC or CTR encryption with no visible MAC or AEAD.
    UnauthenticatedCipher,
    /// A file names a post-quantum algorithm but never uses one.
    FakePqc,
    /// TLS/SSH configuration that weakens transport security or blocks PQC.
    TlsConfig,
    /// Non-cryptographic random generators near key material.
    WeakRandomness,
    /// Evidence that post-quantum cryptography is in use (informational).
    PqcSignal,
    /// Operational observations about a live TLS endpoint.
    TlsEndpoint,
}

impl Category {
    /// Every category, in report order.
    pub const ALL: [Category; 11] = [
        Self::QuantumVulnerable,
        Self::Secret,
        Self::HardcodedKey,
        Self::WeakAlgorithm,
        Self::UnauthenticatedCipher,
        Self::FakePqc,
        Self::TlsConfig,
        Self::WeakRandomness,
        Self::TlsEndpoint,
        Self::SecretInTest,
        Self::PqcSignal,
    ];

    /// Stable kebab-case identifier, identical to the JSON value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuantumVulnerable => "quantum-vulnerable",
            Self::Secret => "secret",
            Self::HardcodedKey => "hardcoded-key",
            Self::SecretInTest => "secret-in-test",
            Self::WeakAlgorithm => "weak-algorithm",
            Self::UnauthenticatedCipher => "unauthenticated-cipher",
            Self::FakePqc => "fake-pqc",
            Self::TlsConfig => "tls-config",
            Self::WeakRandomness => "weak-randomness",
            Self::PqcSignal => "pqc-signal",
            Self::TlsEndpoint => "tls-endpoint",
        }
    }
}

/// One finding, from either the static scan or the TLS probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Rule identifier (see `docs/RULES.md`).
    pub rule: String,
    pub category: Category,
    pub severity: Severity,
    /// Path relative to the scan root, with `/` separators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-based line number. `None` for whole-file findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Endpoint host, for TLS findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Endpoint port, for TLS findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Evidence: the trimmed source line (secrets redacted) or a short
    /// description for whole-file and TLS findings.
    pub evidence: String,
}

impl Finding {
    /// Human-readable location: `path:line`, `path` or `host:port`.
    pub fn location(&self) -> String {
        match (&self.file, self.line, &self.host, self.port) {
            (Some(f), Some(l), _, _) => format!("{f}:{l}"),
            (Some(f), None, _, _) => f.clone(),
            (None, _, Some(h), Some(p)) if h.contains(':') => format!("[{h}]:{p}"),
            (None, _, Some(h), Some(p)) => format!("{h}:{p}"),
            (None, _, Some(h), None) => h.clone(),
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_threshold() {
        assert!(Severity::High.meets(Severity::Medium));
        assert!(Severity::Medium.meets(Severity::Medium));
        assert!(!Severity::Low.meets(Severity::Medium));
        assert!(!Severity::Info.meets(Severity::Low));
    }

    #[test]
    fn category_ids_match_serde() {
        for c in Category::ALL {
            let json = serde_json::to_string(&c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
        }
    }

    #[test]
    fn location_formats() {
        let mut f = Finding {
            rule: "x".into(),
            category: Category::Secret,
            severity: Severity::High,
            file: Some("a/b.py".into()),
            line: Some(3),
            host: None,
            port: None,
            evidence: String::new(),
        };
        assert_eq!(f.location(), "a/b.py:3");
        f.line = None;
        assert_eq!(f.location(), "a/b.py");
        f.file = None;
        f.host = Some("example.com".into());
        f.port = Some(443);
        assert_eq!(f.location(), "example.com:443");
        f.host = Some("2001:db8::1".into());
        assert_eq!(f.location(), "[2001:db8::1]:443");
    }
}
