// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Keys and certificates stored in files: what they are, never what they
//! hold.
//!
//! Reads X.509 certificates, certificate requests (PKCS #10), public keys
//! (SubjectPublicKeyInfo and PKCS #1), private keys (PKCS #8, PKCS #1,
//! SEC 1, DSA and OpenSSH), JSON Web Keys and key sets (RFC 7517) and
//! OpenSSH public keys: PEM blocks (also inside code and configuration),
//! DER files, JSON and text lines. For each it gives the key algorithm with
//! its size or curve and, for certificates and requests, the signature
//! algorithm, the subject's common name and the end of validity.
//!
//! Parsing only: nothing is verified and nothing is decrypted. Of a private
//! key only the type is kept; no key value is stored or printed.

mod der;
mod jwk;
pub mod oid;
mod pem;
mod ssh;

use std::fmt;

use crate::model::Primitive;

/// What a decoded object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Certificate,
    /// A certificate signing request (PKCS #10).
    Request,
    PublicKey,
    PrivateKey,
}

/// How it was stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Pem,
    Der,
    Jwk,
    OpenSsh,
}

impl Encoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pem => "PEM",
            Self::Der => "DER",
            Self::Jwk => "JWK",
            Self::OpenSsh => "OpenSSH",
        }
    }
}

/// A key algorithm, with its size or curve when the file gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    /// Modulus size in bits.
    Rsa(Option<usize>),
    /// Named curve as the catalog writes it (`P-256`), or its OID.
    Ec(Option<String>),
    Ed25519,
    Ed448,
    X25519,
    X448,
    /// Size of the prime `p` in bits.
    Dsa(Option<usize>),
    /// Size of the prime `p` in bits.
    Dh(Option<usize>),
    /// ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), by
    /// parameter set (`ML-DSA-65`).
    PostQuantum(&'static str),
    /// An algorithm not named here: its OID or JWK key type.
    Other(String),
}

impl Key {
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Key::PostQuantum(_))
    }

    /// The name to look the key up by in the algorithm catalog, its
    /// primitive, and the parameter to report. `signing` picks ECDSA over
    /// ECDH, and RSA signatures over RSA key transport, for a key that could
    /// do either. `None` for an algorithm not named here.
    pub fn asset(&self, signing: bool) -> Option<(&'static str, Primitive, Option<String>)> {
        use Primitive::{KeyEstablishment, Signature};
        let either = if signing { Signature } else { KeyEstablishment };
        Some(match self {
            Key::Rsa(bits) => ("RSA", either, bits.map(|b| format!("RSA-{b}"))),
            Key::Ec(curve) if signing => ("ECDSA", Signature, curve.clone()),
            Key::Ec(curve) => ("ECDH", KeyEstablishment, curve.clone()),
            Key::Ed25519 => ("Ed25519", Signature, None),
            Key::Ed448 => ("Ed448", Signature, None),
            Key::X25519 => ("X25519", KeyEstablishment, None),
            Key::X448 => ("X448", KeyEstablishment, None),
            Key::Dsa(bits) => ("DSA", Signature, bits.map(|b| format!("DSA-{b}"))),
            Key::Dh(bits) => ("DH", KeyEstablishment, bits.map(|b| format!("DH-{b}"))),
            Key::PostQuantum(name) if name.starts_with("ML-KEM") => (name, KeyEstablishment, None),
            Key::PostQuantum(name) => (name, Signature, None),
            Key::Other(_) => return None,
        })
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Key::Rsa(Some(b)) => write!(f, "RSA-{b}"),
            Key::Rsa(None) => f.write_str("RSA"),
            Key::Ec(Some(c)) => write!(f, "EC {c}"),
            Key::Ec(None) => f.write_str("EC"),
            Key::Ed25519 => f.write_str("Ed25519"),
            Key::Ed448 => f.write_str("Ed448"),
            Key::X25519 => f.write_str("X25519"),
            Key::X448 => f.write_str("X448"),
            Key::Dsa(Some(b)) => write!(f, "DSA-{b}"),
            Key::Dsa(None) => f.write_str("DSA"),
            Key::Dh(Some(b)) => write!(f, "DH-{b}"),
            Key::Dh(None) => f.write_str("DH"),
            Key::PostQuantum(name) => f.write_str(name),
            Key::Other(s) => write!(f, "unknown algorithm {s}"),
        }
    }
}

/// One key, certificate or request found in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Material {
    pub form: Form,
    pub encoding: Encoding,
    /// The key algorithm; `None` for a private key whose type cannot be read
    /// (encrypted, or not decodable).
    pub key: Option<Key>,
    /// Certificates and requests: the signature algorithm (`RSA-SHA256`).
    pub signature: Option<String>,
    /// Certificates and requests: the subject's common name.
    pub subject: Option<String>,
    /// Certificates and requests: the whole subject name (`C=BR, CN=...`).
    pub subject_name: Option<String>,
    /// Certificates: the issuer's name.
    pub issuer_name: Option<String>,
    /// Certificates: the serial number, in hexadecimal (`01:a2:...`).
    pub serial: Option<String>,
    /// Certificates: the start of the validity period, in Unix seconds.
    pub not_before: Option<i64>,
    /// Certificates: the end of the validity period, in Unix seconds.
    pub not_after: Option<i64>,
    /// JSON Web Keys: the key ID.
    pub kid: Option<String>,
    /// The format declares the key for signing (`true`) or for encryption
    /// (`false`): JWK `use` or `alg`.
    pub signing: Option<bool>,
    /// The private key is encrypted.
    pub encrypted: bool,
    /// The content was decoded. `false` for a private key known only by its
    /// PEM label.
    pub decoded: bool,
    /// Text files: the 1-based line where it starts (the PEM `BEGIN` line).
    pub line: Option<usize>,
    /// Text files: the 1-based line where it ends (the PEM `END` line).
    pub end_line: Option<usize>,
}

impl Material {
    fn new(form: Form, encoding: Encoding, key: Option<Key>) -> Material {
        Material {
            form,
            encoding,
            key,
            signature: None,
            subject: None,
            subject_name: None,
            issuer_name: None,
            serial: None,
            not_before: None,
            not_after: None,
            kid: None,
            signing: None,
            encrypted: false,
            decoded: true,
            line: None,
            end_line: None,
        }
    }
}

#[cfg(test)]
impl Material {
    pub(crate) fn for_tests(form: Form, key: Option<Key>) -> Material {
        Material::new(form, Encoding::Pem, key)
    }
}

/// Everything in a key or certificate file read as text: PEM blocks, JSON
/// Web Keys when the text is JSON, and OpenSSH public key lines.
pub fn from_text(text: &str) -> Vec<Material> {
    let mut found = pem_blocks(text);
    found.extend(jwks(text));
    found.extend(ssh_public_keys(text));
    found
}

/// The PEM blocks of a text, also when they sit in a string literal or an
/// indented configuration value. Blocks that do not decode are left out,
/// except private keys, which are reported by their label alone.
pub fn pem_blocks(text: &str) -> Vec<Material> {
    pem::blocks(text)
        .into_iter()
        .filter_map(|b| {
            let mut m = der::from_pem_block(b.label, b.der.as_deref(), b.encrypted)?;
            m.line = Some(b.line);
            m.end_line = Some(b.end_line);
            Some(m)
        })
        .collect()
}

/// The JSON Web Keys of a JSON text: a key, a key set, or keys anywhere in
/// a larger document. Symmetric keys (`oct`) are left out.
pub fn jwks(text: &str) -> Vec<Material> {
    jwk::keys(text)
}

/// OpenSSH public keys, one per line (`.pub` files, `authorized_keys`,
/// cloud-init user data).
pub fn ssh_public_keys(text: &str) -> Vec<Material> {
    ssh::public_keys(text)
}

/// A DER file: a certificate, a certificate request, a public key or a
/// private key (PKCS #8, plain or encrypted).
pub fn from_der(bytes: &[u8]) -> Option<Material> {
    der::from_der(bytes)
}

/// Size in bits of a big-endian unsigned integer, without leading zeros.
fn bits(bytes: &[u8]) -> Option<usize> {
    let start = bytes.iter().position(|&b| b != 0)?;
    let rest = &bytes[start..];
    Some(rest.len() * 8 - rest[0].leading_zeros() as usize)
}

/// Text from a file shown in a report: printable, at most 64 characters.
fn shown(s: &str) -> String {
    shown_up_to(s, 64)
}

/// `s` without control characters, at most `max` characters, trimmed.
fn shown_up_to(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
pub(crate) mod test_der {
    //! A minimal DER writer for building test inputs. The keys it builds
    //! have the right structure and meaningless values: they are not keys.

    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len = n.to_be_bytes();
            let skip = len.iter().position(|&b| b != 0).unwrap_or(len.len() - 1);
            out.push(0x80 | (len.len() - skip) as u8);
            out.extend_from_slice(&len[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    pub fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &items.concat())
    }

    /// A positive INTEGER of `bits` bits (top bit set, other bytes 0x5a).
    pub fn int_bits(bits: usize) -> Vec<u8> {
        let len = bits.div_ceil(8);
        let mut v = vec![0x5a; len];
        let top = bits - (len - 1) * 8;
        v[0] = 1 << (top - 1);
        if v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        tlv(0x02, &v)
    }

    pub fn int(n: u8) -> Vec<u8> {
        tlv(0x02, &[n])
    }

    pub fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut chunk = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                chunk.push(0x80 | (rest & 0x7f) as u8);
                rest >>= 7;
            }
            chunk.reverse();
            body.extend(chunk);
        }
        tlv(0x06, &body)
    }

    pub fn octets(content: &[u8]) -> Vec<u8> {
        tlv(0x04, content)
    }

    pub fn bit_string(content: &[u8]) -> Vec<u8> {
        let mut v = vec![0];
        v.extend_from_slice(content);
        tlv(0x03, &v)
    }

    pub fn pem(label: &str, der: &[u8]) -> String {
        let b64 = data_encoding::BASE64.encode(der);
        let mut s = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).unwrap());
            s.push('\n');
        }
        s.push_str(&format!("-----END {label}-----\n"));
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bit_lengths() {
        assert_eq!(bits(&[0x00, 0x80, 0x00]), Some(16));
        assert_eq!(bits(&[0x01]), Some(1));
        assert_eq!(bits(&[0x00, 0x00]), None);
        let mut modulus = vec![0x00, 0xc1];
        modulus.extend([0u8; 255]);
        assert_eq!(bits(&modulus), Some(2048));
    }

    #[test]
    fn assets_as_the_catalog_names_them() {
        use Primitive::*;
        assert_eq!(
            Key::Rsa(Some(2048)).asset(true),
            Some(("RSA", Signature, Some("RSA-2048".into())))
        );
        assert_eq!(
            Key::Rsa(None).asset(false),
            Some(("RSA", KeyEstablishment, None))
        );
        assert_eq!(
            Key::Ec(Some("P-256".into())).asset(false).unwrap().0,
            "ECDH"
        );
        assert_eq!(
            Key::PostQuantum("ML-KEM-768").asset(true).unwrap().1,
            KeyEstablishment
        );
        assert_eq!(Key::Other("1.2.3".into()).asset(true), None);
        assert_eq!(Key::Ec(Some("P-384".into())).to_string(), "EC P-384");
        assert_eq!(Key::PostQuantum("ML-DSA-65").to_string(), "ML-DSA-65");
    }

    #[test]
    fn report_text_is_printable_and_short() {
        assert_eq!(shown(" example.com\u{1b}[31m "), "example.com[31m");
        assert_eq!(shown(&"a".repeat(100)).len(), 64);
    }
}
