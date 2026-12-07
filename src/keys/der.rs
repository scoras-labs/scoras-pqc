// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! DER structures: X.509 certificates (RFC 5280) and certificate requests
//! (RFC 2986) through `x509-parser`, and the key containers it does not
//! cover: SubjectPublicKeyInfo, PKCS #1 (RFC 8017), PKCS #8 (RFC 5958),
//! SEC 1 (RFC 5915) and the OpenSSL DSA private key. Of a private key only
//! the algorithm identifier, the curve and the size of the public modulus
//! or prime are read.

use x509_parser::asn1_rs::{Class, FromDer, Tag};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::der_parser::ber::BerObject;
use x509_parser::der_parser::der::parse_der;
use x509_parser::objects::oid_registry;
use x509_parser::prelude::{X509Name, parse_x509_certificate};
use x509_parser::x509::SubjectPublicKeyInfo;

use super::oid::{self, algorithm_name, curve_name};
use super::{Encoding, Form, Key, Material, bits, shown, shown_up_to};

const RSA: &str = "1.2.840.113549.1.1.1";
const RSA_OAEP: &str = "1.2.840.113549.1.1.7";
const RSA_PSS: &str = "1.2.840.113549.1.1.10";
const EC: &str = "1.2.840.10045.2.1";
const DSA: &str = "1.2.840.10040.4.1";
const DH_X942: &str = "1.2.840.10046.2.1";
const DH_PKCS3: &str = "1.2.840.113549.1.3.1";

/// Reads the algorithm of one private key container.
type KeyReader = fn(&[u8]) -> Option<Key>;

/// The material of a PEM block, by its label. `None` for labels that are
/// not keys or certificates, and for blocks that do not decode, except
/// private keys, which are kept with what the label says.
pub(super) fn from_pem_block(
    label: &str,
    der: Option<&[u8]>,
    encrypted_header: bool,
) -> Option<Material> {
    let private = |key: Option<Key>, decoded: bool, encrypted: bool| {
        let mut m = Material::new(Form::PrivateKey, Encoding::Pem, key);
        m.decoded = decoded;
        m.encrypted = encrypted;
        m
    };
    Some(match label {
        "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
            certificate(der?, Encoding::Pem)?
        }
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => request(der?, Encoding::Pem)?,
        "PUBLIC KEY" => Material::new(Form::PublicKey, Encoding::Pem, Some(spki(der?)?)),
        "RSA PUBLIC KEY" => {
            let key = Key::Rsa(Some(rsa_public_bits(der?)?));
            Material::new(Form::PublicKey, Encoding::Pem, Some(key))
        }
        "PRIVATE KEY" => match der.and_then(pkcs8) {
            Some(key) => private(Some(key), true, false),
            None => private(None, false, false),
        },
        "ENCRYPTED PRIVATE KEY" => private(None, der.is_some_and(encrypted_pkcs8), true),
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
            let (family, read): (Key, KeyReader) = match label {
                "RSA PRIVATE KEY" => (Key::Rsa(None), rsa_private),
                "EC PRIVATE KEY" => (Key::Ec(None), ec_private),
                _ => (Key::Dsa(None), dsa_private),
            };
            // A body encrypted with RFC 1421 headers is not DER; the label
            // still gives the algorithm.
            match der.filter(|_| !encrypted_header).and_then(read) {
                Some(key) => private(Some(key), true, false),
                None => private(Some(family), encrypted_header, encrypted_header),
            }
        }
        "OPENSSH PRIVATE KEY" => {
            let mut m = match der.and_then(super::ssh::private_key) {
                Some((key, encrypted)) => private(key, true, encrypted),
                None => private(None, false, false),
            };
            m.encoding = Encoding::OpenSsh;
            m
        }
        other if other.contains("PRIVATE KEY") => private(None, false, false),
        _ => return None,
    })
}

/// A DER file: certificate, request, public key or private key.
pub(super) fn from_der(bytes: &[u8]) -> Option<Material> {
    if let Some(m) = certificate(bytes, Encoding::Der).or_else(|| request(bytes, Encoding::Der)) {
        return Some(m);
    }
    if let Some(key) = spki(bytes) {
        return Some(Material::new(Form::PublicKey, Encoding::Der, Some(key)));
    }
    let mut m = match pkcs8(bytes) {
        Some(key) => Material::new(Form::PrivateKey, Encoding::Der, Some(key)),
        None if encrypted_pkcs8(bytes) => {
            let mut m = Material::new(Form::PrivateKey, Encoding::Der, None);
            m.encrypted = true;
            m
        }
        None => return None,
    };
    m.decoded = true;
    Some(m)
}

fn certificate(der: &[u8], encoding: Encoding) -> Option<Material> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let mut m = Material::new(
        Form::Certificate,
        encoding,
        Some(spki_key(cert.public_key())),
    );
    m.signature = Some(algorithm_name(
        &cert.signature_algorithm.algorithm.to_id_string(),
    ));
    m.subject = common_name(cert.subject());
    m.subject_name = name(cert.subject());
    m.issuer_name = name(cert.issuer());
    m.serial = Some(shown_up_to(&cert.raw_serial_as_string(), MAX_NAME)).filter(|s| !s.is_empty());
    m.not_before = Some(cert.validity().not_before.timestamp());
    m.not_after = Some(cert.validity().not_after.timestamp());
    Some(m)
}

fn request(der: &[u8], encoding: Encoding) -> Option<Material> {
    let (_, req) = X509CertificationRequest::from_der(der).ok()?;
    let info = &req.certification_request_info;
    let mut m = Material::new(Form::Request, encoding, Some(spki_key(&info.subject_pki)));
    m.signature = Some(algorithm_name(
        &req.signature_algorithm.algorithm.to_id_string(),
    ));
    m.subject = common_name(&info.subject);
    m.subject_name = name(&info.subject);
    Some(m)
}

fn common_name(name: &X509Name<'_>) -> Option<String> {
    let cn = name.iter_common_name().next()?.as_str().ok()?;
    Some(shown(cn)).filter(|s| !s.is_empty())
}

/// Names and serial numbers longer than this are cut.
const MAX_NAME: usize = 256;

/// A distinguished name as text (`C=BR, O=Example, CN=example.com`).
fn name(name: &X509Name<'_>) -> Option<String> {
    let text = name.to_string_with_registry(oid_registry()).ok()?;
    Some(shown_up_to(&text, MAX_NAME)).filter(|s| !s.is_empty())
}

/// A whole DER input that is one object.
fn object(der: &[u8]) -> Option<BerObject<'_>> {
    match parse_der(der) {
        Ok(([], obj)) => Some(obj),
        _ => None,
    }
}

fn integer_bits(o: &BerObject<'_>) -> Option<usize> {
    bits(o.as_slice().ok()?)
}

/// Size of `p`, the first INTEGER of DSA and Diffie-Hellman parameters.
fn prime_bits(params: &BerObject<'_>) -> Option<usize> {
    integer_bits(params.as_sequence().ok()?.first()?)
}

fn spki(der: &[u8]) -> Option<Key> {
    match SubjectPublicKeyInfo::from_der(der) {
        Ok(([], spki)) => Some(spki_key(&spki)),
        _ => None,
    }
}

fn spki_key(spki: &SubjectPublicKeyInfo<'_>) -> Key {
    let id = spki.algorithm.algorithm.to_id_string();
    let params = spki.algorithm.parameters.as_ref();
    // DSA and Diffie-Hellman parameters are a SEQUENCE whose content starts
    // with the prime.
    let prime = || {
        let (_, p) = parse_der(params?.data).ok()?;
        integer_bits(&p)
    };
    match id.as_str() {
        RSA | RSA_OAEP | RSA_PSS => Key::Rsa(rsa_public_bits(&spki.subject_public_key.data)),
        EC => Key::Ec(
            params
                .and_then(|p| p.as_oid().ok())
                .map(|o| curve_name(&o.to_id_string())),
        ),
        DSA => Key::Dsa(prime()),
        DH_X942 | DH_PKCS3 => Key::Dh(prime()),
        other => oid::key_by_oid(other).unwrap_or_else(|| Key::Other(other.to_string())),
    }
}

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
fn rsa_public_bits(der: &[u8]) -> Option<usize> {
    integer_bits(object(der)?.as_sequence().ok()?.first()?)
}

/// PrivateKeyInfo (OneAsymmetricKey) ::= SEQUENCE { version,
/// AlgorithmIdentifier, privateKey OCTET STRING, ... }
fn pkcs8(der: &[u8]) -> Option<Key> {
    let obj = object(der)?;
    let items = obj.as_sequence().ok()?;
    items.first()?.as_u32().ok()?;
    let algorithm = items.get(1)?.as_sequence().ok()?;
    let id = algorithm.first()?.as_oid().ok()?.to_id_string();
    let params = algorithm.get(1);
    let inner = items.get(2)?.as_slice().ok()?;
    Some(match id.as_str() {
        RSA | RSA_OAEP | RSA_PSS => rsa_private(inner).unwrap_or(Key::Rsa(None)),
        EC => {
            let curve = params
                .and_then(|p| p.as_oid().ok())
                .map(|o| curve_name(&o.to_id_string()));
            match curve {
                Some(c) => Key::Ec(Some(c)),
                None => ec_private(inner).unwrap_or(Key::Ec(None)),
            }
        }
        DSA => Key::Dsa(params.and_then(prime_bits)),
        DH_X942 | DH_PKCS3 => Key::Dh(params.and_then(prime_bits)),
        other => oid::key_by_oid(other).unwrap_or_else(|| Key::Other(other.to_string())),
    })
}

/// EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
fn encrypted_pkcs8(der: &[u8]) -> bool {
    let Some(obj) = object(der) else {
        return false;
    };
    match obj.as_sequence().map(Vec::as_slice) {
        Ok([algorithm, data]) => {
            algorithm
                .as_sequence()
                .ok()
                .and_then(|a| a.first())
                .is_some_and(|o| o.as_oid().is_ok())
                && data.as_slice().is_ok()
        }
        _ => false,
    }
}

/// RSAPrivateKey ::= SEQUENCE { version, modulus INTEGER, ... }
fn rsa_private(der: &[u8]) -> Option<Key> {
    let obj = object(der)?;
    let items = obj.as_sequence().ok()?;
    items.first()?.as_u32().ok()?;
    Some(Key::Rsa(Some(integer_bits(items.get(1)?)?)))
}

/// ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING,
/// [0] parameters OPTIONAL, [1] publicKey OPTIONAL }
fn ec_private(der: &[u8]) -> Option<Key> {
    let obj = object(der)?;
    let items = obj.as_sequence().ok()?;
    if items.first()?.as_u32().ok()? != 1 {
        return None;
    }
    items.get(1)?.as_slice().ok()?;
    let curve = items
        .iter()
        .find(|o| o.class() == Class::ContextSpecific && o.tag() == Tag(0))
        .and_then(|o| o.as_slice().ok())
        .and_then(|data| parse_der(data).ok())
        .and_then(|(_, p)| p.as_oid().ok().map(|o| curve_name(&o.to_id_string())));
    Some(Key::Ec(curve))
}

/// The OpenSSL DSA private key: SEQUENCE { version 0, p, q, g, y, x }.
fn dsa_private(der: &[u8]) -> Option<Key> {
    let obj = object(der)?;
    match obj.as_sequence().ok()?.as_slice() {
        [version, p, _, _, _, _] if version.as_u32().ok()? == 0 => {
            Some(Key::Dsa(Some(integer_bits(p)?)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_der::*;
    use super::*;

    fn algorithm(oid_str: &str, params: Option<Vec<u8>>) -> Vec<u8> {
        let mut items = vec![oid(oid_str)];
        items.extend(params);
        seq(&items)
    }

    fn rsa_public(n_bits: usize) -> Vec<u8> {
        seq(&[int_bits(n_bits), int(3)])
    }

    fn spki_der(alg: Vec<u8>, key: &[u8]) -> Vec<u8> {
        seq(&[alg, bit_string(key)])
    }

    #[test]
    fn public_keys() {
        let rsa = spki_der(algorithm(RSA, Some(vec![0x05, 0x00])), &rsa_public(3072));
        assert_eq!(spki(&rsa), Some(Key::Rsa(Some(3072))));
        let ec = spki_der(algorithm(EC, Some(oid("1.3.132.0.34"))), &[4; 97]);
        assert_eq!(spki(&ec), Some(Key::Ec(Some("P-384".into()))));
        let ed = spki_der(algorithm("1.3.101.112", None), &[1; 32]);
        assert_eq!(spki(&ed), Some(Key::Ed25519));
        let dsa_params = seq(&[int_bits(2048), int_bits(224), int_bits(2048)]);
        let dsa = spki_der(algorithm(DSA, Some(dsa_params)), &int_bits(2048));
        assert_eq!(spki(&dsa), Some(Key::Dsa(Some(2048))));
        let mlkem = spki_der(algorithm("2.16.840.1.101.3.4.4.2", None), &[7; 1184]);
        assert_eq!(spki(&mlkem), Some(Key::PostQuantum("ML-KEM-768")));
        let unknown = spki_der(algorithm("1.2.3.4", None), &[1]);
        assert_eq!(spki(&unknown), Some(Key::Other("1.2.3.4".into())));
        assert_eq!(rsa_public_bits(&rsa_public(2048)), Some(2048));
        assert_eq!(spki(b"not der"), None);
    }

    #[test]
    fn private_keys_give_only_their_type() {
        let rsa1 = seq(&[int(0), int_bits(4096), int(3), int_bits(4096)]);
        assert_eq!(rsa_private(&rsa1), Some(Key::Rsa(Some(4096))));
        let p8 = seq(&[
            int(0),
            algorithm(RSA, Some(vec![0x05, 0x00])),
            octets(&rsa1),
        ]);
        assert_eq!(pkcs8(&p8), Some(Key::Rsa(Some(4096))));

        let sec1 = seq(&[
            int(1),
            octets(&[9; 32]),
            tlv(0xa0, &oid("1.2.840.10045.3.1.7")),
        ]);
        assert_eq!(ec_private(&sec1), Some(Key::Ec(Some("P-256".into()))));
        let p8_ec = seq(&[int(0), algorithm(EC, None), octets(&sec1)]);
        assert_eq!(pkcs8(&p8_ec), Some(Key::Ec(Some("P-256".into()))));

        let p8_ed = seq(&[
            int(0),
            algorithm("1.3.101.112", None),
            octets(&octets(&[9; 32])),
        ]);
        assert_eq!(pkcs8(&p8_ed), Some(Key::Ed25519));
        let p8_mldsa = seq(&[
            int(0),
            algorithm("2.16.840.1.101.3.4.3.18", None),
            octets(&[9; 32]),
        ]);
        assert_eq!(pkcs8(&p8_mldsa), Some(Key::PostQuantum("ML-DSA-65")));

        let dsa = seq(&[
            int(0),
            int_bits(1024),
            int_bits(160),
            int_bits(1024),
            int_bits(1024),
            int_bits(160),
        ]);
        assert_eq!(dsa_private(&dsa), Some(Key::Dsa(Some(1024))));

        let encrypted = seq(&[algorithm("1.2.840.113549.1.5.13", None), octets(&[1; 64])]);
        assert!(encrypted_pkcs8(&encrypted));
        assert_eq!(pkcs8(&encrypted), None);
        assert!(!encrypted_pkcs8(&p8));
    }

    #[test]
    fn pem_labels() {
        let rsa1 = seq(&[int(0), int_bits(2048), int(3)]);
        let m = from_pem_block("RSA PRIVATE KEY", Some(&rsa1), false).unwrap();
        assert_eq!(
            (m.form, m.key.clone(), m.decoded),
            (Form::PrivateKey, Some(Key::Rsa(Some(2048))), true)
        );
        let enc = from_pem_block("RSA PRIVATE KEY", Some(&[1, 2, 3]), true).unwrap();
        assert_eq!(
            (enc.key, enc.encrypted, enc.decoded),
            (Some(Key::Rsa(None)), true, true)
        );
        let header_only = from_pem_block("PRIVATE KEY", None, false).unwrap();
        assert_eq!((header_only.key, header_only.decoded), (None, false));
        let pgp = from_pem_block("PGP PRIVATE KEY BLOCK", None, false).unwrap();
        assert_eq!(pgp.form, Form::PrivateKey);
        assert!(from_pem_block("CERTIFICATE", None, false).is_none());
        assert!(from_pem_block("CERTIFICATE", Some(b"junk"), false).is_none());
        assert!(from_pem_block("X509 CRL", Some(b"junk"), false).is_none());
        assert!(from_pem_block("EC PARAMETERS", Some(&oid("1.3.132.0.34")), false).is_none());
    }

    #[test]
    fn der_files() {
        let rsa = spki_der(algorithm(RSA, Some(vec![0x05, 0x00])), &rsa_public(2048));
        let m = from_der(&rsa).unwrap();
        assert_eq!((m.form, m.encoding), (Form::PublicKey, Encoding::Der));
        let p8 = seq(&[
            int(0),
            algorithm("1.3.101.112", None),
            octets(&octets(&[9; 32])),
        ]);
        let m = from_der(&p8).unwrap();
        assert_eq!((m.form, m.key), (Form::PrivateKey, Some(Key::Ed25519)));
        assert!(from_der(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
        let mut trailing = rsa.clone();
        trailing.push(0);
        assert!(from_der(&trailing).is_none());
    }
}
