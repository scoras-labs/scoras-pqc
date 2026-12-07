// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Findings from keys and certificates (parsed by [`crate::keys`]).
//!
//! - Key and certificate files (`.pem`, `.crt`, `.der`, `.jwk`, `id_rsa`,
//!   `authorized_keys`, ...) are read by the key parsers only: the line rules
//!   would read base64 as words.
//! - In code and configuration, PEM blocks, OpenSSH public key lines and,
//!   in configuration, JSON Web Keys are parsed as well. A parsed private
//!   key takes over the pattern finding on its line, and pattern findings on
//!   the base64 lines of a decoded block are dropped.
//!
//! A certificate or request whose key or signature is classical is
//! `classical-certificate`, with its expiry date in the evidence; a classical
//! public key is `classical-public-key`; post-quantum keys and certificates
//! are `pqc-adoption`. A private key is `private-key-block` with its type in
//! the asset, never its content.

use crate::keys::{self, Form, Key, Material, oid};
use crate::model::{
    Category, Certificate, CertificateKind, Confidence, Context, Deadline, Detection, Finding,
    Severity,
};
use crate::{algorithms, catalog, clock};

use super::walk::{Candidate, FileKind};

/// A DER object: a SEQUENCE with a long-form length, or a short one that
/// spans the whole file (an Ed25519 key). Text that merely starts with `0`
/// does not qualify.
pub fn looks_like_der(bytes: &[u8]) -> bool {
    match bytes {
        [0x30, 0x81..=0x84, ..] => true,
        [0x30, n, rest @ ..] => usize::from(*n) == rest.len(),
        _ => false,
    }
}

/// The findings of a DER key or certificate file.
pub fn scan_der(c: &Candidate, bytes: &[u8], out: &mut Vec<Finding>) {
    if let Some(m) = keys::from_der(bytes) {
        out.extend(finding(c, c.context, &m, None));
    }
}

/// The findings of a key or certificate file read as text.
pub fn scan_key_text(c: &Candidate, text: &str, out: &mut Vec<Finding>) {
    for m in keys::from_text(text) {
        out.extend(finding(c, c.context, &m, None));
    }
}

/// Every key and certificate in one file given to `cert`, each with its
/// finding (`None` when its algorithm is not classified). Bytes that look
/// like DER are read as DER, and as text when they do not decode.
pub fn inspect(rel: &str, context: Context, bytes: &[u8]) -> Vec<(Material, Option<Finding>)> {
    let c = Candidate {
        path: rel.into(),
        rel: rel.to_string(),
        kind: FileKind::Keys,
        context,
        context_fixed: true,
    };
    let der = if looks_like_der(bytes) {
        keys::from_der(bytes)
    } else {
        None
    };
    let found = match der {
        Some(m) => vec![m],
        None => keys::from_text(&String::from_utf8_lossy(bytes)),
    };
    found
        .into_iter()
        .map(|m| {
            let f = finding(&c, context, &m, None);
            (m, f)
        })
        .collect()
}

/// Whether a code or configuration file may hold keys worth parsing.
pub fn may_hold_keys(kind: FileKind, text: &str) -> bool {
    text.contains("-----BEGIN ")
        || text.contains("ssh-")
        || text.contains("ecdsa-sha2-")
        || (kind == FileKind::Config && text.contains("\"kty\""))
}

/// Parse the keys of a code or configuration file and merge their findings
/// into the file's pattern findings (`found`).
pub fn merge_embedded(c: &Candidate, text: &str, context: Context, found: &mut Vec<Finding>) {
    let mut materials = keys::pem_blocks(text);
    materials.extend(keys::ssh_public_keys(text));
    if c.kind == FileKind::Config {
        materials.extend(keys::jwks(text));
    }
    // A private key known only by its label is the pattern rule's finding.
    materials.retain(|m| m.decoded);
    if materials.is_empty() {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut parsed = Vec::new();
    for m in &materials {
        let line = m.line.and_then(|n| lines.get(n - 1)).copied();
        let Some(f) = finding(c, context, m, line) else {
            continue;
        };
        if let (Some(begin), Some(end)) = (m.line, m.end_line) {
            found.retain(|p| !p.line.is_some_and(|l| l > begin && l <= end));
        }
        found.retain(|p| !(p.line == f.line && p.category == f.category));
        parsed.push(f);
    }
    found.extend(parsed);
}

/// The finding for one key or certificate. `embedded` is the line of a PEM
/// block found in code or configuration: a private key there keeps the
/// pattern rule's evidence, and so its fingerprint.
fn finding(
    c: &Candidate,
    context: Context,
    m: &Material,
    embedded: Option<&str>,
) -> Option<Finding> {
    let mut f = match m.form {
        Form::PrivateKey => private_key(c.kind, m, embedded),
        Form::Certificate | Form::Request => certificate(m)?,
        Form::PublicKey => public_key(m)?,
    };
    if m.decoded {
        f.confidence = Confidence::High;
        f.detection = Detection::Parsed;
    }
    if context == Context::Test && f.category == Category::Secret {
        f.category = Category::SecretInTest;
        f.severity = Severity::Low;
    }
    f.file = Some(c.rel.clone());
    f.line = m.line;
    f.context = Some(context);
    Some(f)
}

fn private_key(kind: FileKind, m: &Material, embedded: Option<&str>) -> Finding {
    let evidence = match embedded {
        Some(line) => super::line_evidence(kind, line),
        None => describe(m),
    };
    let mut f = catalog::expect("private-key-block").finding(evidence);
    let asset = m
        .key
        .as_ref()
        .and_then(|k| k.asset(m.signing.unwrap_or(true)));
    if let (Some(a), Some((name, primitive, parameter))) = (f.asset.as_mut(), asset) {
        let resolved = algorithms::lookup(name, primitive);
        a.algorithm = Some(
            resolved
                .map_or(name, |r| r.algorithm.name.as_str())
                .to_string(),
        );
        a.parameter = parameter.or_else(|| resolved.and_then(|r| r.parameter.map(str::to_string)));
    }
    f
}

/// Neither post-quantum nor unknown.
fn classical(k: &Key) -> bool {
    !k.is_post_quantum() && !matches!(k, Key::Other(_))
}

fn certificate(m: &Material) -> Option<Finding> {
    let signature = m.signature.as_deref().and_then(oid::signature_key);
    // A classical key, or else a classical signature, makes the certificate
    // quantum-vulnerable; otherwise a post-quantum key is adoption.
    let (rule, key) = match (&m.key, signature) {
        (Some(k), _) if classical(k) => ("classical-certificate", k.clone()),
        (_, Some(s)) if classical(&s) => ("classical-certificate", s),
        (Some(k), _) if k.is_post_quantum() => ("pqc-adoption", k.clone()),
        _ => return None,
    };
    let mut f = catalog::expect(rule).finding(describe(m));
    resolve(&mut f, &key, true);
    f.certificate = Some(details(m));
    if rule == "classical-certificate"
        && let (Some(t), Some(d)) = (m.not_after, &f.deadline)
    {
        f.evidence.push_str(&deadline_note(t, d));
    }
    Some(f)
}

fn public_key(m: &Material) -> Option<Finding> {
    let key = m.key.as_ref().filter(|k| !matches!(k, Key::Other(_)))?;
    let rule = if key.is_post_quantum() {
        "pqc-adoption"
    } else {
        "classical-public-key"
    };
    let mut f = catalog::expect(rule).finding(describe(m));
    resolve(&mut f, key, m.signing.unwrap_or(true));
    Some(f)
}

/// Classify the finding by its key, as the algorithm catalog does.
fn resolve(f: &mut Finding, key: &Key, signing: bool) {
    let Some((name, primitive, parameter)) = key.asset(signing) else {
        return;
    };
    if let Some(r) = algorithms::lookup(name, primitive) {
        r.apply(f);
    }
    if let Some(asset) = f.asset.as_mut() {
        // The rule's default primitive gives way to the key's (an X25519
        // certificate key establishes keys).
        asset.primitive = primitive;
        if parameter.is_some() {
            asset.parameter = parameter;
        }
    }
}

/// Names and validity of a certificate or request.
fn details(m: &Material) -> Certificate {
    Certificate {
        kind: match m.form {
            Form::Request => CertificateKind::Request,
            _ => CertificateKind::Certificate,
        },
        format: m.encoding.as_str().to_string(),
        subject: m.subject_name.clone(),
        issuer: m.issuer_name.clone(),
        serial_number: m.serial.clone(),
        not_before: m.not_before.map(clock::rfc3339),
        not_after: m.not_after.map(clock::rfc3339),
        signature_algorithm: m.signature.clone(),
    }
}

/// A certificate valid past a transition date says so.
fn deadline_note(not_after: i64, d: &Deadline) -> String {
    let year: u16 = clock::rfc3339(not_after)[..4].parse().unwrap_or(0);
    if year > d.disallowed_after {
        format!(
            " (after {}, when {} disallows it)",
            d.disallowed_after, d.source
        )
    } else if year > d.deprecated_after {
        format!(
            " (after {}, when {} deprecates it)",
            d.deprecated_after, d.source
        )
    } else {
        String::new()
    }
}

/// The evidence: what the object is, never what it holds.
fn describe(m: &Material) -> String {
    let mut head = match m.form {
        Form::Certificate => "X.509 certificate".to_string(),
        Form::Request => "PKCS #10 request".to_string(),
        Form::PublicKey => "public key".to_string(),
        Form::PrivateKey if m.encrypted => "encrypted private key".to_string(),
        Form::PrivateKey => "private key".to_string(),
    };
    let mut details = Vec::new();
    match m.form {
        Form::Certificate | Form::Request => {
            if let Some(cn) = &m.subject {
                head.push_str(&format!(" CN={cn}"));
            }
            if let Some(k) = &m.key {
                details.push(format!("key {k}"));
            }
            if let Some(s) = &m.signature {
                details.push(format!("signature {s}"));
            }
            if let Some(t) = m.not_after {
                details.push(format!("notAfter {}", &clock::rfc3339(t)[..10]));
            }
        }
        Form::PublicKey | Form::PrivateKey => {
            if let Some(k) = &m.key {
                head.push_str(&format!(" {k}"));
            }
            let mut source = m.encoding.as_str().to_string();
            if let Some(kid) = &m.kid {
                source.push_str(&format!(", kid {kid}"));
            }
            head.push_str(&format!(" ({source})"));
        }
    }
    if details.is_empty() {
        head
    } else {
        format!("{head}: {}", details.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::test_der::*;
    use crate::model::{Primitive, QuantumStatus};

    fn candidate(rel: &str, kind: FileKind, context: Context) -> Candidate {
        Candidate {
            path: rel.into(),
            rel: rel.to_string(),
            kind,
            context,
            context_fixed: false,
        }
    }

    fn rsa_spki(bits: usize) -> Vec<u8> {
        seq(&[
            seq(&[oid("1.2.840.113549.1.1.1"), vec![0x05, 0x00]]),
            bit_string(&seq(&[int_bits(bits), int(3)])),
        ])
    }

    fn ec_sec1() -> Vec<u8> {
        seq(&[
            int(1),
            octets(&[9; 32]),
            tlv(0xa0, &oid("1.2.840.10045.3.1.7")),
        ])
    }

    fn summary(f: &Finding) -> (&str, Option<usize>, Detection, Option<&str>, Option<&str>) {
        let a = f.asset.as_ref();
        (
            f.rule.as_str(),
            f.line,
            f.detection,
            a.and_then(|a| a.algorithm.as_deref()),
            a.and_then(|a| a.parameter.as_deref()),
        )
    }

    #[test]
    fn key_files() {
        let text = format!(
            "{}{}",
            pem("PUBLIC KEY", &rsa_spki(2048)),
            pem("EC PRIVATE KEY", &ec_sec1())
        );
        let c = candidate("keys/service.pem", FileKind::Keys, Context::Production);
        let mut out = Vec::new();
        scan_key_text(&c, &text, &mut out);
        let got: Vec<_> = out.iter().map(summary).collect();
        assert_eq!(
            got,
            [
                (
                    "classical-public-key",
                    Some(1),
                    Detection::Parsed,
                    Some("RSA"),
                    Some("RSA-2048")
                ),
                (
                    "private-key-block",
                    Some(10),
                    Detection::Parsed,
                    Some("ECDSA"),
                    Some("P-256")
                ),
            ]
        );
        assert_eq!(out[0].evidence, "public key RSA-2048 (PEM)");
        assert_eq!(out[0].quantum_status, Some(QuantumStatus::Vulnerable));
        assert_eq!(out[1].evidence, "private key EC P-256 (PEM)");
        assert_eq!(
            out[1].asset.as_ref().unwrap().primitive,
            Primitive::PrivateKey
        );
        assert_eq!(out[1].confidence, Confidence::High);
    }

    #[test]
    fn private_keys_in_tests_are_low_and_unreadable_ones_stay_patterns() {
        let c = candidate("tests/data/key.pem", FileKind::Keys, Context::Test);
        let mut out = Vec::new();
        scan_key_text(
            &c,
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].category, out[0].severity, out[0].detection),
            (Category::SecretInTest, Severity::Low, Detection::Pattern)
        );
        assert_eq!(out[0].evidence, "private key (PEM)");
    }

    #[test]
    fn der_files() {
        let c = candidate("certs/key.der", FileKind::Keys, Context::Production);
        assert!(looks_like_der(&rsa_spki(2048)));
        assert!(!looks_like_der(b"0123 text"));
        assert!(looks_like_der(&[0x30, 0x03, 0x02, 0x01, 0x00]));
        assert!(!looks_like_der(b"0A text that starts with a zero"));
        let mut out = Vec::new();
        scan_der(&c, &rsa_spki(4096), &mut out);
        assert_eq!(out[0].evidence, "public key RSA-4096 (DER)");
        assert_eq!(out[0].line, None);
    }

    #[test]
    fn embedded_blocks_take_over_their_lines() {
        let block = pem("RSA PRIVATE KEY", &seq(&[int(0), int_bits(2048), int(3)]));
        let text = format!("KEY = \"\"\"\n{block}\"\"\"\n");
        let c = candidate("app/settings.py", FileKind::Code, Context::Production);
        // What the pattern rules found: the header, and a word in the base64.
        let header = super::super::line_evidence(FileKind::Code, "-----BEGIN RSA PRIVATE KEY-----");
        let mut pattern_header = catalog::expect("private-key-block").finding(header.clone());
        pattern_header.line = Some(2);
        let mut noise = catalog::expect("weak-cipher").finding("DES".into());
        noise.line = Some(4);
        let mut found = vec![pattern_header, noise];
        merge_embedded(&c, &text, Context::Production, &mut found);
        assert_eq!(found.len(), 1);
        assert_eq!(
            summary(&found[0]),
            (
                "private-key-block",
                Some(2),
                Detection::Parsed,
                Some("RSA"),
                Some("RSA-2048")
            )
        );
        assert_eq!(found[0].evidence, header, "same evidence, same fingerprint");
    }

    #[test]
    fn header_only_blocks_in_code_keep_the_pattern_finding() {
        let c = candidate("app/k.py", FileKind::Code, Context::Production);
        let mut pattern = catalog::expect("private-key-block").finding("x".into());
        pattern.line = Some(1);
        let mut found = vec![pattern.clone()];
        merge_embedded(
            &c,
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
            Context::Production,
            &mut found,
        );
        assert_eq!(found, [pattern]);
    }

    #[test]
    fn certificates_say_when_they_outlive_the_deadline() {
        let d = Deadline {
            deprecated_after: 2030,
            disallowed_after: 2035,
            source: "NIST IR 8547".into(),
        };
        // 2031-06-01 and 2036-06-01, UTC.
        assert_eq!(
            deadline_note(1_938_038_400, &d),
            " (after 2030, when NIST IR 8547 deprecates it)"
        );
        assert_eq!(
            deadline_note(2_095_891_200, &d),
            " (after 2035, when NIST IR 8547 disallows it)"
        );
        assert_eq!(deadline_note(1_830_297_600, &d), "");
    }

    #[test]
    fn certificates_carry_their_names_and_validity() {
        let m = Material {
            signature: Some("RSA-SHA256".into()),
            subject: Some("example.com".into()),
            subject_name: Some("O=Example, CN=example.com".into()),
            issuer_name: Some("CN=Example CA".into()),
            serial: Some("01:a2".into()),
            // 2026-01-01 and 2028-01-01, UTC.
            not_before: Some(1_767_225_600),
            not_after: Some(1_830_297_600),
            ..Material::for_tests(Form::Certificate, Some(Key::Rsa(Some(2048))))
        };
        assert_eq!(
            certificate(&m).unwrap().certificate,
            Some(Certificate {
                kind: CertificateKind::Certificate,
                format: "PEM".into(),
                subject: Some("O=Example, CN=example.com".into()),
                issuer: Some("CN=Example CA".into()),
                serial_number: Some("01:a2".into()),
                not_before: Some("2026-01-01T00:00:00Z".into()),
                not_after: Some("2028-01-01T00:00:00Z".into()),
                signature_algorithm: Some("RSA-SHA256".into()),
            })
        );
        let request = Material {
            signature: Some("ECDSA-SHA256".into()),
            subject_name: Some("CN=example.org".into()),
            ..Material::for_tests(Form::Request, Some(Key::Ec(Some("P-256".into()))))
        };
        let c = certificate(&request).unwrap().certificate.unwrap();
        assert_eq!(c.kind, CertificateKind::Request);
        assert_eq!((c.issuer, c.not_after), (None, None));
        // Keys have no certificate details.
        let key = Material::for_tests(Form::PublicKey, Some(Key::Ed25519));
        assert_eq!(public_key(&key).unwrap().certificate, None);
    }

    #[test]
    fn certificate_classification() {
        let cert = |key: Key, signature: &str| Material {
            signature: Some(signature.to_string()),
            subject: Some("example.com".into()),
            not_after: Some(2_095_891_200),
            ..Material::for_tests(Form::Certificate, Some(key))
        };
        let rsa = certificate(&cert(Key::Rsa(Some(2048)), "RSA-SHA256")).unwrap();
        assert_eq!(rsa.rule, "classical-certificate");
        assert_eq!(
            rsa.evidence,
            "X.509 certificate CN=example.com: key RSA-2048, signature RSA-SHA256, notAfter 2036-06-01 (after 2035, when NIST IR 8547 disallows it)"
        );
        let mixed = certificate(&cert(Key::PostQuantum("ML-DSA-65"), "RSA-SHA256")).unwrap();
        assert_eq!(
            (
                mixed.rule.as_str(),
                mixed.asset.unwrap().algorithm.as_deref()
            ),
            ("classical-certificate", Some("RSA"))
        );
        let pq = certificate(&cert(Key::PostQuantum("ML-DSA-65"), "ML-DSA-65")).unwrap();
        assert_eq!(pq.rule, "pqc-adoption");
        assert_eq!(pq.quantum_status, Some(QuantumStatus::Safe));
        assert!(certificate(&cert(Key::Other("1.2.3".into()), "1.2.3.4")).is_none());
    }
}
