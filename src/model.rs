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

/// How sure a detection is. It depends on the method: a measured TLS
/// handshake is `high`, a specific text pattern `medium`, a heuristic `low`.
/// Confidence is reported next to severity and never changes it: `--fail-on`
/// always uses the severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    #[default]
    Medium,
    Low,
}

impl Confidence {
    pub const ALL: [Confidence; 3] = [Self::High, Self::Medium, Self::Low];

    /// Stable lowercase identifier, identical to the JSON value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// How a finding was detected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Detection {
    /// A text pattern in source or configuration (line or whole-file rule).
    #[default]
    Pattern,
    /// A call to a known cryptographic API, found in the syntax tree of a
    /// supported language and resolved through the file's imports.
    Ast,
    /// Read by a parser for its format: a key or certificate (X.509,
    /// PKCS #8, JSON Web Key, OpenSSH) or a server configuration directive
    /// (nginx, Apache httpd, HAProxy).
    Parsed,
    /// A live TLS handshake.
    Network,
}

impl Detection {
    pub const ALL: [Detection; 4] = [Self::Pattern, Self::Ast, Self::Parsed, Self::Network];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pattern => "pattern",
            Self::Ast => "ast",
            Self::Parsed => "parsed",
            Self::Network => "network",
        }
    }
}

/// Where a finding sits in the scanned tree. Static findings only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Context {
    /// Application code and configuration.
    Production,
    /// Test code, fixtures and specs (see `scan::walk::is_test_path`), and
    /// Rust `#[cfg(test)]` items.
    Test,
    /// Third-party code copied into the tree (`third_party/`).
    Vendor,
    /// Generated files, recognized by a header comment.
    Generated,
    /// Documentation (`docs/`, `doc/`).
    Docs,
    /// Examples and samples (`examples/`, `samples/`).
    Example,
}

impl Context {
    pub const ALL: [Context; 6] = [
        Self::Production,
        Self::Test,
        Self::Vendor,
        Self::Generated,
        Self::Docs,
        Self::Example,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Test => "test",
            Self::Vendor => "vendor",
            Self::Generated => "generated",
            Self::Docs => "docs",
            Self::Example => "example",
        }
    }
}

/// What a cryptographic asset (or the finding about it) is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Primitive {
    /// Key agreement or key transport (ECDH, DH, RSA encryption, ML-KEM).
    KeyEstablishment,
    Signature,
    /// Block or stream cipher.
    Cipher,
    /// Block cipher mode of operation.
    CipherMode,
    Hash,
    /// Random number generation.
    Random,
    /// Transport protocol settings (TLS versions, certificate verification).
    Protocol,
    Certificate,
    /// A private key: a PEM block in a file, or a key file.
    PrivateKey,
    /// Passwords, tokens and API keys.
    Credential,
    /// Fixed keys, nonces, IVs or seeds.
    KeyMaterial,
}

impl Primitive {
    pub const ALL: [Primitive; 11] = [
        Self::KeyEstablishment,
        Self::Signature,
        Self::Cipher,
        Self::CipherMode,
        Self::Hash,
        Self::Random,
        Self::Protocol,
        Self::Certificate,
        Self::PrivateKey,
        Self::Credential,
        Self::KeyMaterial,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyEstablishment => "key-establishment",
            Self::Signature => "signature",
            Self::Cipher => "cipher",
            Self::CipherMode => "cipher-mode",
            Self::Hash => "hash",
            Self::Random => "random",
            Self::Protocol => "protocol",
            Self::Certificate => "certificate",
            Self::PrivateKey => "private-key",
            Self::Credential => "credential",
            Self::KeyMaterial => "key-material",
        }
    }
}

/// Standing of an asset against a cryptographically relevant quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuantumStatus {
    /// Broken by Shor's algorithm (RSA, ECC, finite-field DH).
    Vulnerable,
    /// Security margin reduced by Grover's algorithm (symmetric ciphers, hashes).
    Weakened,
    /// A standardized post-quantum algorithm (ML-KEM, ML-DSA, SLH-DSA).
    Safe,
    /// A hybrid of a classic and a post-quantum algorithm (X25519MLKEM768).
    Hybrid,
    Unknown,
}

impl QuantumStatus {
    pub const ALL: [QuantumStatus; 5] = [
        Self::Vulnerable,
        Self::Weakened,
        Self::Safe,
        Self::Hybrid,
        Self::Unknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerable => "vulnerable",
            Self::Weakened => "weakened",
            Self::Safe => "safe",
            Self::Hybrid => "hybrid",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether a weak primitive protects anything. Set by rules whose
/// algorithms are common outside security (weak hashes); see
/// `scan::usage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Usage {
    /// Next to passwords, tokens, signatures, verification or authentication.
    Security,
    /// A checksum, ETag, cache key, fingerprint or deduplication digest, or
    /// declared with `usedforsecurity=False`.
    NonSecurity,
    /// Nothing on the line says either way.
    Unknown,
}

impl Usage {
    pub const ALL: [Usage; 3] = [Self::Security, Self::NonSecurity, Self::Unknown];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::NonSecurity => "non-security",
            Self::Unknown => "unknown",
        }
    }
}

/// Standing of an asset against classical attacks, today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClassicalStatus {
    Acceptable,
    /// Still works but scheduled for removal (TLS 1.0 and 1.1).
    Deprecated,
    /// Practical attacks exist or the standard disallows it (MD5, DES, RC4, ECB).
    Broken,
    Unknown,
}

impl ClassicalStatus {
    pub const ALL: [ClassicalStatus; 4] = [
        Self::Acceptable,
        Self::Deprecated,
        Self::Broken,
        Self::Unknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acceptable => "acceptable",
            Self::Deprecated => "deprecated",
            Self::Broken => "broken",
            Self::Unknown => "unknown",
        }
    }
}

/// The cryptographic asset a finding is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAsset {
    pub primitive: Primitive,
    /// Canonical algorithm name when known (`RSA`, `X25519MLKEM768`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Key size, curve or mode when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
}

/// A published transition date for the asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deadline {
    /// Deprecated after the end of this year.
    pub deprecated_after: u16,
    /// Disallowed after the end of this year.
    pub disallowed_after: u16,
    /// The document that sets the dates.
    pub source: String,
}

/// What a parsed certificate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateKind {
    /// An X.509 certificate.
    Certificate,
    /// A PKCS #10 certificate signing request.
    Request,
}

impl CertificateKind {
    pub const ALL: [CertificateKind; 2] = [Self::Certificate, Self::Request];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Request => "request",
        }
    }
}

/// A certificate or certificate request read from a file: whom it names, who
/// issued it and how long it is valid. Never key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub kind: CertificateKind,
    /// `PEM` or `DER`.
    pub format: String,
    /// Subject distinguished name (`C=BR, O=Example, CN=example.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Issuer distinguished name; certificates only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Serial number in hexadecimal (`01:a2:...`); certificates only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// Start of the validity period, RFC 3339 UTC; certificates only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// End of the validity period, RFC 3339 UTC; certificates only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// Signature algorithm (`RSA-SHA256`, `ML-DSA-65`, or the OID when it is
    /// not known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
}

/// A TLS setting read from a server configuration file by a parser for its
/// format: which directive, where, and what it leaves enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSetting {
    /// The software the file configures: `nginx`, `apache`, `haproxy`,
    /// `openssl` or `openssh`.
    pub software: String,
    /// The directive as written (`ssl_protocols`, `SSLProtocol`, `bind`).
    pub directive: String,
    /// The block it is written in (`server example.com`, `VirtualHost
    /// *:443`, `frontend web`); absent at the top level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The protocol versions the directive leaves enabled, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
    /// The key-exchange groups it allows, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Whether those groups include a hybrid or post-quantum one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid: Option<bool>,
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
    /// Rule family, `domain.topic` (for example `pqc.key-establishment`).
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub confidence: Confidence,
    #[serde(default)]
    pub detection: Detection,
    /// Production or test code; static findings only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<CryptoAsset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantum_status: Option<QuantumStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_status: Option<ClassicalStatus>,
    /// Recommended replacement, in English.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<Deadline>,
    /// Results under the policy profiles asked for with `--policy`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy: Vec<crate::policy::PolicyResult>,
    /// Stable identity across runs (see `fingerprint`).
    #[serde(default)]
    pub fingerprint: String,
    /// Security or non-security use, for rules that classify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// Certificates and requests read from a file: their names and validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
    /// Server configuration read by a parser: the setting behind the finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ConfigSetting>,
}

impl Finding {
    /// A finding with no location and neutral classification. Rules build
    /// findings through `catalog::RuleMeta::finding`, which fills the rest.
    pub fn new(rule: &str, category: Category, severity: Severity, evidence: String) -> Finding {
        Finding {
            rule: rule.to_string(),
            category,
            severity,
            file: None,
            line: None,
            host: None,
            port: None,
            evidence,
            family: String::new(),
            confidence: Confidence::default(),
            detection: Detection::default(),
            context: None,
            asset: None,
            quantum_status: None,
            classical_status: None,
            replacement: None,
            deadline: None,
            policy: Vec::new(),
            fingerprint: String::new(),
            usage: None,
            certificate: None,
            config: None,
        }
    }

    /// True unless the finding sits in test, vendored, generated,
    /// documentation or example code. Live findings have no context and
    /// count as production.
    pub fn in_production(&self) -> bool {
        matches!(self.context, None | Some(Context::Production))
    }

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
    fn enum_ids_match_serde() {
        fn same<T: Serialize>(v: T, id: &str) {
            assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{id}\""));
        }
        for c in Confidence::ALL {
            same(c, c.as_str());
        }
        for d in Detection::ALL {
            same(d, d.as_str());
        }
        for c in Context::ALL {
            same(c, c.as_str());
        }
        for u in Usage::ALL {
            same(u, u.as_str());
        }
        for p in Primitive::ALL {
            same(p, p.as_str());
        }
        for q in QuantumStatus::ALL {
            same(q, q.as_str());
        }
        for c in ClassicalStatus::ALL {
            same(c, c.as_str());
        }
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
        let mut f = Finding::new("x", Category::Secret, Severity::High, String::new());
        f.file = Some("a/b.py".into());
        f.line = Some(3);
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
