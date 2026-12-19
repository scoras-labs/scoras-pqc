// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! CycloneDX cryptography bill of materials (CBOM), version 1.6 or 1.7.
//! An inventory of the cryptographic assets a scan found, with where it found
//! them. Post-quantum assets are components like any other; there is no
//! `vulnerabilities` section. docs/CBOM.md describes the mapping.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use serde_json::{Map, Value, json};

use super::{CbomSpec, DISCLAIMER, ScanReport, quantum_rank};
use crate::model::{
    Certificate, CertificateKind, ClassicalStatus, Confidence, Context, Detection, Finding,
    Primitive, QuantumStatus,
};
use crate::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

/// Property namespace for fields CycloneDX does not define.
const NS: &str = "scoras-pqc";

/// CycloneDX algorithm primitive for a catalog algorithm. `None` means the
/// catalog has an algorithm this table does not know (a test prevents it).
pub fn primitive(name: &str, p: Primitive) -> Option<&'static str> {
    Some(match p {
        Primitive::KeyEstablishment => match name {
            "RSA" => "pke",
            "ECDH" | "X25519" | "X448" | "DH" => "key-agree",
            "ML-KEM"
            | "HQC"
            | "X25519MLKEM768"
            | "SecP256r1MLKEM768"
            | "SecP384r1MLKEM1024"
            | "mlkem768x25519-sha256"
            | "sntrup761x25519-sha512" => "kem",
            _ => return None,
        },
        Primitive::Signature => match name {
            "RSA" | "ECDSA" | "EdDSA" | "DSA" | "ML-DSA" | "SLH-DSA" | "FN-DSA" => "signature",
            _ => return None,
        },
        Primitive::Cipher => match name {
            "AES-128" | "AES-192" | "AES-256" | "3DES" | "DES" | "RC2" | "Blowfish" => {
                "block-cipher"
            }
            "ChaCha20-Poly1305" => "ae",
            "RC4" => "stream-cipher",
            _ => return None,
        },
        Primitive::CipherMode => match name {
            "ECB" => "block-cipher",
            _ => return None,
        },
        Primitive::Hash => match name {
            "MD4" | "MD5" | "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" | "SHA3-256"
            | "SHA3-384" | "SHA3-512" => "hash",
            _ => return None,
        },
        _ => return None,
    })
}

/// CycloneDX 1.7 algorithm family, when the family is in its list.
fn family(name: &str) -> Option<&'static str> {
    Some(match name {
        "ECDH" | "X25519" | "X448" => "ECDH",
        "DH" => "FFDH",
        "ML-KEM" => "ML-KEM",
        "ECDSA" => "ECDSA",
        "EdDSA" => "EdDSA",
        "DSA" => "DSA",
        "ML-DSA" => "ML-DSA",
        "SLH-DSA" => "SLH-DSA",
        "AES-128" | "AES-192" | "AES-256" => "AES",
        "ChaCha20-Poly1305" => "ChaCha20",
        "3DES" => "3DES",
        "DES" => "DES",
        "RC2" => "RC2",
        "RC4" => "RC4",
        "Blowfish" => "Blowfish",
        "MD4" => "MD4",
        "MD5" => "MD5",
        "SHA-1" => "SHA-1",
        "SHA-256" | "SHA-384" | "SHA-512" => "SHA-2",
        "SHA3-256" | "SHA3-384" | "SHA3-512" => "SHA-3",
        _ => return None,
    })
}

/// The parameter set: what follows the name in the parameter (`ML-KEM-768`
/// gives `768`), or the size in the name (`AES-128` gives `128`).
fn parameter_set(name: &str, parameter: Option<&str>) -> Option<String> {
    if let Some(rest) = parameter.and_then(|p| p.strip_prefix(&format!("{name}-"))) {
        return Some(rest.to_string());
    }
    let sized = name.starts_with("AES-")
        || name.starts_with("SHA3-")
        || matches!(name, "SHA-256" | "SHA-384" | "SHA-512");
    if sized {
        let (_, size) = name.rsplit_once('-')?;
        if !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()) {
            return Some(size.to_string());
        }
    }
    None
}

/// NIST security category, only where an official document sets it.
fn nist_level(
    name: &str,
    set: Option<&str>,
    q: Option<QuantumStatus>,
    c: Option<ClassicalStatus>,
) -> Option<u8> {
    if q == Some(QuantumStatus::Vulnerable) || c == Some(ClassicalStatus::Broken) {
        // ECB is a mode, not an algorithm with a strength.
        return (name != "ECB").then_some(0);
    }
    let level = |s: &str| match s {
        "128" | "512" => 1,
        "192" | "768" => 3,
        "256" | "1024" => 5,
        _ => 0,
    };
    let lv = match (name, set) {
        // FIPS 203.
        ("ML-KEM", Some(s @ ("512" | "768" | "1024"))) => level(s),
        // FIPS 204.
        ("ML-DSA", Some("44")) => 2,
        ("ML-DSA", Some("65")) => 3,
        ("ML-DSA", Some("87")) => 5,
        // FIPS 205: the security parameter is in the set name.
        ("SLH-DSA", Some(s)) => {
            let n = s.trim_end_matches(['s', 'f']);
            level(n.rsplit('-').next().unwrap_or(""))
        }
        // The categories are defined by these searches.
        ("AES-128", _) => 1,
        ("AES-192", _) => 3,
        ("AES-256", _) => 5,
        ("SHA-256" | "SHA3-256", _) => 2,
        ("SHA-384" | "SHA3-384", _) => 4,
        // Hybrids: the category of their ML-KEM component.
        ("X25519MLKEM768" | "SecP256r1MLKEM768" | "mlkem768x25519-sha256", _) => 3,
        ("SecP384r1MLKEM1024", _) => 5,
        _ => 0,
    };
    (lv > 0).then_some(lv)
}

/// Curve name as CycloneDX recommends, from the algorithm or parameter.
fn curve(name: &str, parameter: Option<&str>) -> Option<&'static str> {
    let head = parameter
        .map(|p| p.split(" with ").next().unwrap_or(p))
        .unwrap_or("");
    Some(match (name, head) {
        (_, "P-256") => "nist/P-256",
        (_, "P-384") => "nist/P-384",
        (_, "P-521") => "nist/P-521",
        (_, "secp256k1") => "secg/secp256k1",
        (_, "Ed25519") => "other/Ed25519",
        (_, "Ed448") => "other/Ed448",
        ("X25519", _) => "other/Curve25519",
        ("X448", _) => "other/Curve448",
        _ => return None,
    })
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn property(name: &str, value: impl Into<String>) -> Value {
    json!({ "name": format!("{NS}:{name}"), "value": value.into() })
}

fn occurrence(f: &Finding) -> Value {
    let mut o = Map::new();
    o.insert(
        "location".into(),
        json!(f.file.as_deref().unwrap_or_default()),
    );
    if let Some(line) = f.line {
        o.insert("line".into(), json!(line));
    }
    o.insert("additionalContext".into(), json!(f.evidence));
    Value::Object(o)
}

/// The CycloneDX confidence of a level: a fixed ordinal mapping that keeps
/// the order of the three levels. It is not a calibrated probability
/// (docs/CBOM.md#evidence-and-confidence).
fn ordinal_confidence(c: Confidence) -> f64 {
    match c {
        Confidence::High => 0.9,
        Confidence::Medium => 0.6,
        Confidence::Low => 0.3,
    }
}

/// The CycloneDX identity technique of a detection method.
fn technique(d: Detection) -> &'static str {
    match d {
        Detection::Pattern | Detection::Ast => "source-code-analysis",
        Detection::Parsed | Detection::Network => "other",
    }
}

/// What the method did, for `methods[].value`.
fn method_description(d: Detection) -> &'static str {
    match d {
        Detection::Pattern => "text pattern in source or configuration",
        Detection::Ast => "call to a known cryptographic API resolved from the syntax tree",
        Detection::Parsed => {
            "key, certificate or server configuration read by a parser for its format"
        }
        Detection::Network => "live TLS handshake",
    }
}

/// The highest confidence of some findings (`Confidence::ALL` is ordered
/// from high to low).
fn highest(findings: &[&Finding]) -> Option<Confidence> {
    Confidence::ALL
        .into_iter()
        .find(|c| findings.iter().any(|f| f.confidence == *c))
}

/// The labels of a component, aggregated over its findings: the highest
/// confidence; each detection and each context once, in the order of the
/// model (`production` first).
fn evidence_properties(findings: &[&Finding]) -> Vec<Value> {
    let mut props = Vec::new();
    if let Some(c) = highest(findings) {
        props.push(property("confidence", c.as_str()));
    }
    let detections: Vec<&str> = Detection::ALL
        .into_iter()
        .filter(|d| findings.iter().any(|f| f.detection == *d))
        .map(Detection::as_str)
        .collect();
    props.push(property("detection", detections.join(",")));
    let contexts: Vec<&str> = Context::ALL
        .into_iter()
        .filter(|c| findings.iter().any(|f| f.context == Some(*c)))
        .map(Context::as_str)
        .collect();
    if !contexts.is_empty() {
        props.push(property("context", contexts.join(",")));
    }
    props
}

/// `evidence` of a component: the CycloneDX identity, one method per
/// detection with the highest confidence of its findings, and one
/// occurrence per finding.
fn evidence(findings: &[&Finding]) -> Value {
    let methods: Vec<Value> = Detection::ALL
        .into_iter()
        .filter_map(|d| {
            let of: Vec<&Finding> = findings
                .iter()
                .copied()
                .filter(|f| f.detection == d)
                .collect();
            highest(&of).map(|c| {
                json!({
                    "technique": technique(d),
                    "confidence": ordinal_confidence(c),
                    "value": method_description(d),
                })
            })
        })
        .collect();
    let occurrences: Vec<Value> = findings.iter().map(|f| occurrence(f)).collect();
    match highest(findings) {
        Some(c) => json!({
            "identity": [{
                "field": "name",
                "confidence": ordinal_confidence(c),
                "methods": methods,
            }],
            "occurrences": occurrences,
        }),
        None => json!({ "occurrences": occurrences }),
    }
}

fn joined<'a>(items: impl Iterator<Item = &'a str>) -> String {
    items
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(",")
}

/// Type of fixed key material, from the words of the flagged line.
fn material_type(evidence: &str) -> (&'static str, &'static str) {
    let words = crate::scan::usage::words(evidence);
    let has = |w: &[&str]| words.iter().any(|x| w.contains(&x.as_str()));
    if has(&["iv", "ivs"]) {
        ("initialization-vector", "initialization vector")
    } else if has(&["nonce", "nonces"]) {
        ("nonce", "nonce")
    } else if has(&["salt"]) {
        ("salt", "salt")
    } else if has(&["seed"]) {
        ("seed", "seed")
    } else {
        ("key", "key")
    }
}

/// An algorithm or protocol: one component for many findings.
struct Asset<'a> {
    primitive: Primitive,
    name: &'a str,
    parameter: Option<&'a str>,
    findings: Vec<&'a Finding>,
}

fn common_properties(findings: &[&Finding]) -> Vec<Value> {
    let first = findings[0];
    let mut props = Vec::new();
    if let Some(q) = first.quantum_status {
        props.push(property("quantum-status", q.as_str()));
    }
    if let Some(c) = first.classical_status {
        props.push(property("classical-status", c.as_str()));
    }
    if let Some(r) = &first.replacement {
        props.push(property("replacement", r.as_str()));
    }
    props
}

fn usage_properties(findings: &[&Finding]) -> Vec<Value> {
    vec![
        property("rules", joined(findings.iter().map(|f| f.rule.as_str()))),
        property(
            "contexts",
            joined(
                findings
                    .iter()
                    .filter_map(|f| f.context.map(|c| c.as_str())),
            ),
        ),
        property("findings", findings.len().to_string()),
    ]
}

fn asset_component(a: &Asset<'_>, spec: CbomSpec) -> Value {
    let display = match a.parameter {
        Some(p) if p.starts_with(a.name) => p.to_string(),
        Some(p) => format!("{} {p}", a.name),
        None => a.name.to_string(),
    };
    let first = a.findings[0];
    let mut props = common_properties(&a.findings);
    if let Some(p) = a.parameter {
        props.push(property("parameter", p));
    }
    props.extend(usage_properties(&a.findings));
    props.extend(evidence_properties(&a.findings));
    let evidence = evidence(&a.findings);

    if a.primitive == Primitive::Protocol {
        let (kind, version) = match a.name.split_once(' ') {
            Some(("TLS", v)) => ("tls", v),
            Some((_, v)) => ("other", v),
            None => ("other", ""),
        };
        let mut pp = Map::new();
        pp.insert("type".into(), json!(kind));
        if !version.is_empty() {
            pp.insert("version".into(), json!(version));
        }
        return json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/protocol/{}", slug(a.name)),
            "name": a.name,
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp },
            "evidence": evidence,
            "properties": props,
        });
    }

    let mut ap = Map::new();
    let param = a.parameter.unwrap_or("");
    let mut prim = primitive(a.name, a.primitive).unwrap_or("unknown");
    if a.name.starts_with("AES-") {
        if param.starts_with("GCM") {
            prim = "ae";
        } else if param == "key wrap" {
            prim = match spec {
                CbomSpec::V1_7 => "key-wrap",
                CbomSpec::V1_6 => "other",
            };
        }
    }
    ap.insert("primitive".into(), json!(prim));
    if spec == CbomSpec::V1_7
        && let Some(fam) = family(a.name)
    {
        ap.insert("algorithmFamily".into(), json!(fam));
    }
    let set = parameter_set(a.name, a.parameter);
    if let Some(s) = &set {
        ap.insert("parameterSetIdentifier".into(), json!(s));
    }
    if let Some(c) = curve(a.name, a.parameter) {
        let key = match spec {
            CbomSpec::V1_6 => "curve",
            CbomSpec::V1_7 => "ellipticCurve",
        };
        ap.insert(key.into(), json!(c));
    }
    let mode = if a.name == "ECB" {
        Some("ecb")
    } else if a.name.starts_with("AES-") {
        ["GCM", "CBC", "CTR"]
            .into_iter()
            .find(|m| param.starts_with(m))
            .map(|m| match m {
                "GCM" => "gcm",
                "CBC" => "cbc",
                _ => "ctr",
            })
    } else {
        None
    };
    if let Some(m) = mode {
        ap.insert("mode".into(), json!(m));
    }
    if a.name == "RSA" {
        if param.starts_with("OAEP") {
            ap.insert("padding".into(), json!("oaep"));
        } else if param.starts_with("PKCS #1 v1.5") {
            ap.insert("padding".into(), json!("pkcs1v15"));
        }
    }
    if let Some(lv) = nist_level(
        a.name,
        set.as_deref(),
        first.quantum_status,
        first.classical_status,
    ) {
        ap.insert("nistQuantumSecurityLevel".into(), json!(lv));
    }
    let base = match a.parameter {
        Some(p) if p.starts_with(a.name) => slug(p),
        Some(p) => format!("{}-{}", slug(a.name), slug(p)),
        None => slug(a.name),
    };
    let base = match a.primitive {
        Primitive::Signature if a.name == "RSA" => format!("{base}-signature"),
        _ => base,
    };
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/algorithm/{base}"),
        "name": display,
        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": ap },
        "evidence": evidence,
        "properties": props,
    })
}

/// The encoding of a private key: what a parsed key file names at the end
/// of its evidence (`private key RSA-2048 (DER)`); a PEM block otherwise.
fn private_key_format(evidence: &str) -> &'static str {
    if evidence.ends_with("(DER)") {
        "DER"
    } else if evidence.contains("(JWK") {
        "JWK"
    } else if evidence.ends_with("(OpenSSH)") {
        "OpenSSH"
    } else {
        "PEM"
    }
}

fn material_component(f: &Finding) -> Value {
    let (kind, name, format) =
        if f.asset.as_ref().map(|a| a.primitive) == Some(Primitive::PrivateKey) {
            (
                "private-key",
                "private key",
                Some(private_key_format(&f.evidence)),
            )
        } else {
            let (k, n) = material_type(&f.evidence);
            (k, n, None)
        };
    let mut rp = Map::new();
    rp.insert("type".into(), json!(kind));
    if let Some(fmt) = format {
        rp.insert("format".into(), json!(fmt));
    }
    let short = &f.fingerprint[..f.fingerprint.len().min(16)];
    let mut props = usage_properties(&[f]);
    props.retain(|p| p["name"] != format!("{NS}:findings"));
    props.push(property("fingerprint", f.fingerprint.as_str()));
    props.extend(evidence_properties(&[f]));
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/related-crypto-material/{kind}-{short}"),
        "name": name,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": rp,
        },
        "evidence": evidence(&[f]),
        "properties": props,
    })
}

/// Certificate file extensions, as `certificateExtension` gives them. A
/// certificate written into another file (a YAML value) has none.
const CERTIFICATE_EXTENSIONS: &[&str] = &["pem", "crt", "cer", "der"];

/// An X.509 certificate: one component per certificate finding. `key` is the
/// bom-ref of its key's algorithm component, when there is one.
fn certificate_component(f: &Finding, c: &Certificate, key: Option<&str>, spec: CbomSpec) -> Value {
    let mut cp = Map::new();
    if let Some(s) = &c.subject {
        cp.insert("subjectName".into(), json!(s));
    }
    if let Some(i) = &c.issuer {
        cp.insert("issuerName".into(), json!(i));
    }
    if let Some(t) = &c.not_before {
        cp.insert("notValidBefore".into(), json!(t));
    }
    if let Some(t) = &c.not_after {
        cp.insert("notValidAfter".into(), json!(t));
    }
    cp.insert("certificateFormat".into(), json!("X.509"));
    let ext = f
        .file
        .as_deref()
        .and_then(|p| p.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .filter(|e| CERTIFICATE_EXTENSIONS.contains(&e.as_str()));
    match spec {
        CbomSpec::V1_6 => {
            if let Some(e) = ext {
                cp.insert("certificateExtension".into(), json!(e));
            }
        }
        CbomSpec::V1_7 => {
            if let Some(e) = ext {
                cp.insert("certificateFileExtension".into(), json!(e));
            }
            if let Some(n) = &c.serial_number {
                cp.insert("serialNumber".into(), json!(n));
            }
            if let Some(k) = key {
                cp.insert(
                    "relatedCryptographicAssets".into(),
                    json!([{ "type": "algorithm", "ref": k }]),
                );
            }
        }
    }
    let short = &f.fingerprint[..f.fingerprint.len().min(16)];
    let mut props = common_properties(&[f]);
    props.extend(usage_properties(&[f]));
    props.retain(|p| p["name"] != format!("{NS}:findings"));
    props.push(property("fingerprint", f.fingerprint.as_str()));
    props.extend(evidence_properties(&[f]));
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/certificate/{short}"),
        "name": c.subject.as_deref().unwrap_or("X.509 certificate"),
        "cryptoProperties": { "assetType": "certificate", "certificateProperties": cp },
        "evidence": evidence(&[f]),
        "properties": props,
    })
}

/// `urn:uuid:` from a SHA-256 of the run, formatted as a version 8 UUID.
fn serial_number(r: &ScanReport<'_>) -> String {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(r.generated_at.as_bytes());
    ctx.update(&[0]);
    ctx.update(r.root.as_bytes());
    for f in r.findings {
        ctx.update(&[0]);
        ctx.update(f.fingerprint.as_bytes());
    }
    let d = ctx.finish();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d.as_ref()[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Every component of the CBOM, in report order: algorithms and protocols by
/// quantum status (as in the inventory), then certificates and related
/// material by location.
fn components(findings: &[Finding], spec: CbomSpec) -> Vec<Value> {
    type Key<'a> = (u8, &'static str, &'a str, Option<&'a str>);
    let mut assets: BTreeMap<Key<'_>, Asset<'_>> = BTreeMap::new();
    let mut certificates: Vec<(&Finding, &Certificate, Option<Key<'_>>)> = Vec::new();
    let mut material: Vec<&Finding> = Vec::new();
    for f in findings.iter().filter(|f| f.file.is_some()) {
        let Some(asset) = &f.asset else { continue };
        let mut key = None;
        match (asset.primitive, asset.algorithm.as_deref()) {
            (Primitive::PrivateKey | Primitive::KeyMaterial, _) => material.push(f),
            (Primitive::Protocol, Some(name)) => {
                assets
                    .entry((quantum_rank(f.quantum_status), "protocol", name, None))
                    .or_insert_with(|| Asset {
                        primitive: Primitive::Protocol,
                        name,
                        parameter: None,
                        findings: Vec::new(),
                    })
                    .findings
                    .push(f);
            }
            (p, Some(name)) if primitive(name, p).is_some() => {
                let parameter = asset.parameter.as_deref();
                let k = (quantum_rank(f.quantum_status), p.as_str(), name, parameter);
                key = Some(k);
                assets
                    .entry(k)
                    .or_insert_with(|| Asset {
                        primitive: p,
                        name,
                        parameter,
                        findings: Vec::new(),
                    })
                    .findings
                    .push(f);
            }
            _ => {}
        }
        if let Some(c) = &f.certificate
            && c.kind == CertificateKind::Certificate
        {
            certificates.push((f, c, key));
        }
    }
    let mut out: Vec<Value> = assets.values().map(|a| asset_component(a, spec)).collect();
    unique_refs(&mut out);
    let refs: BTreeMap<Key<'_>, String> = assets
        .keys()
        .zip(&out)
        .map(|(k, c)| (*k, c["bom-ref"].as_str().unwrap_or_default().to_string()))
        .collect();
    out.extend(certificates.into_iter().map(|(f, c, key)| {
        let r = key.and_then(|k| refs.get(&k)).map(String::as_str);
        certificate_component(f, c, r, spec)
    }));
    out.extend(material.into_iter().map(material_component));
    unique_refs(&mut out);
    out
}

/// bom-ref must be unique; references that slug the same get a suffix.
fn unique_refs(components: &mut [Value]) {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for c in components.iter_mut() {
        let r = c["bom-ref"].as_str().unwrap_or_default().to_string();
        let n = seen.entry(r.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            c["bom-ref"] = json!(format!("{r}-{n}"));
        }
    }
}

/// The CBOM of a scan.
pub fn scan(r: &ScanReport<'_>) -> String {
    let spec = r.cbom_spec;
    let bom = json!({
        "$schema": format!("http://cyclonedx.org/schema/bom-{}.schema.json", spec.as_str()),
        "bomFormat": "CycloneDX",
        "specVersion": spec.as_str(),
        "serialNumber": serial_number(r),
        "version": 1,
        "metadata": {
            "timestamp": r.generated_at,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": TOOL_NAME,
                    "version": VERSION,
                    "publisher": VENDOR,
                    "externalReferences": [{ "type": "website", "url": REPO_URL }],
                }]
            },
            "properties": [property("disclaimer", DISCLAIMER)],
        },
        "components": components(r.findings, spec),
    });
    let mut s = serde_json::to_string_pretty(&bom).expect("CBOM serializes");
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, CryptoAsset, Severity};

    fn rsa_finding(
        file: &str,
        confidence: Confidence,
        detection: Detection,
        context: Context,
    ) -> Finding {
        let mut f = Finding::new(
            "rsa-key-exchange",
            Category::QuantumVulnerable,
            Severity::High,
            "rsa.generate_private_key(key_size=2048)".into(),
        );
        f.file = Some(file.into());
        f.line = Some(1);
        f.fingerprint = "0123456789abcdef0123456789abcdef".into();
        f.confidence = confidence;
        f.detection = detection;
        f.context = Some(context);
        f.asset = Some(CryptoAsset {
            primitive: Primitive::KeyEstablishment,
            algorithm: Some("RSA".into()),
            parameter: Some("2048".into()),
        });
        f
    }

    fn prop<'a>(c: &'a Value, name: &str) -> Option<&'a str> {
        c["properties"]
            .as_array()?
            .iter()
            .find(|p| p["name"] == format!("{NS}:{name}"))?["value"]
            .as_str()
    }

    #[test]
    fn ordinal_confidence_mapping_is_fixed() {
        assert_eq!(ordinal_confidence(Confidence::High), 0.9);
        assert_eq!(ordinal_confidence(Confidence::Medium), 0.6);
        assert_eq!(ordinal_confidence(Confidence::Low), 0.3);
    }

    #[test]
    fn detection_maps_to_identity_techniques() {
        assert_eq!(technique(Detection::Pattern), "source-code-analysis");
        assert_eq!(technique(Detection::Ast), "source-code-analysis");
        assert_eq!(technique(Detection::Parsed), "other");
        assert_eq!(technique(Detection::Network), "other");
        for d in Detection::ALL {
            assert!(!method_description(d).is_empty());
        }
    }

    #[test]
    fn single_finding_carries_its_labels_and_identity() {
        let f = rsa_finding(
            "src/a.py",
            Confidence::High,
            Detection::Ast,
            Context::Production,
        );
        for spec in [CbomSpec::V1_6, CbomSpec::V1_7] {
            let out = components(std::slice::from_ref(&f), spec);
            assert_eq!(out.len(), 1);
            let c = &out[0];
            assert_eq!(prop(c, "confidence"), Some("high"));
            assert_eq!(prop(c, "detection"), Some("ast"));
            assert_eq!(prop(c, "context"), Some("production"));
            assert_eq!(
                c["evidence"]["identity"],
                json!([{
                    "field": "name",
                    "confidence": 0.9,
                    "methods": [{
                        "technique": "source-code-analysis",
                        "confidence": 0.9,
                        "value": method_description(Detection::Ast),
                    }],
                }])
            );
            assert_eq!(c["evidence"]["occurrences"][0]["location"], "src/a.py");
        }
    }

    /// The aggregation rule of docs/CBOM.md: an asset found several times
    /// takes the highest confidence of its findings; detection and context
    /// list each value once, in the order of the model (pattern, ast,
    /// parsed, network; production, test, vendor, generated, docs, example);
    /// identity has one method per detection, with the highest confidence of
    /// the findings that detection produced.
    #[test]
    fn aggregation_takes_the_highest_confidence_and_orders_the_labels() {
        let findings = [
            rsa_finding(
                "tests/t.py",
                Confidence::Low,
                Detection::Pattern,
                Context::Test,
            ),
            rsa_finding(
                "vendor/v.py",
                Confidence::Low,
                Detection::Ast,
                Context::Vendor,
            ),
            rsa_finding(
                "src/a.py",
                Confidence::Medium,
                Detection::Ast,
                Context::Production,
            ),
            rsa_finding(
                "tests/u.py",
                Confidence::Medium,
                Detection::Pattern,
                Context::Test,
            ),
        ];
        let expected = |c: &Value| {
            assert_eq!(prop(c, "confidence"), Some("medium"));
            assert_eq!(prop(c, "detection"), Some("pattern,ast"));
            assert_eq!(prop(c, "context"), Some("production,test,vendor"));
            assert_eq!(prop(c, "findings"), Some("4"));
            let id = &c["evidence"]["identity"];
            assert_eq!(id.as_array().unwrap().len(), 1);
            assert_eq!(id[0]["confidence"], json!(0.6));
            let methods = id[0]["methods"].as_array().unwrap();
            assert_eq!(methods.len(), 2);
            assert_eq!(methods[0]["value"], method_description(Detection::Pattern));
            assert_eq!(methods[0]["confidence"], json!(0.6));
            assert_eq!(methods[1]["value"], method_description(Detection::Ast));
            assert_eq!(methods[1]["confidence"], json!(0.6));
            assert_eq!(c["evidence"]["occurrences"].as_array().unwrap().len(), 4);
        };
        let out = components(&findings, CbomSpec::V1_7);
        assert_eq!(out.len(), 1);
        expected(&out[0]);
        // The rule does not depend on the order of the findings.
        let mut reversed = findings.to_vec();
        reversed.reverse();
        let out = components(&reversed, CbomSpec::V1_7);
        expected(&out[0]);
    }

    #[test]
    fn aggregation_with_high_anywhere_is_high() {
        let findings = [
            rsa_finding(
                "src/a.py",
                Confidence::Low,
                Detection::Pattern,
                Context::Production,
            ),
            rsa_finding(
                "examples/e.py",
                Confidence::High,
                Detection::Ast,
                Context::Example,
            ),
        ];
        let c = &components(&findings, CbomSpec::V1_6)[0];
        assert_eq!(prop(c, "confidence"), Some("high"));
        assert_eq!(prop(c, "context"), Some("production,example"));
        assert_eq!(c["evidence"]["identity"][0]["confidence"], json!(0.9));
        let methods = &c["evidence"]["identity"][0]["methods"];
        assert_eq!(methods[0]["confidence"], json!(0.3));
        assert_eq!(methods[1]["confidence"], json!(0.9));
    }

    #[test]
    fn private_key_formats() {
        assert_eq!(private_key_format("PEM = [REDACTED]"), "PEM");
        assert_eq!(private_key_format("private key RSA-2048 (PEM)"), "PEM");
        assert_eq!(private_key_format("private key Ed25519 (DER)"), "DER");
        assert_eq!(
            private_key_format("private key EC P-256 (JWK, kid a)"),
            "JWK"
        );
        assert_eq!(
            private_key_format("private key Ed25519 (OpenSSH)"),
            "OpenSSH"
        );
    }

    #[test]
    fn every_catalog_algorithm_has_a_primitive() {
        for a in &crate::algorithms::catalog().algorithms {
            if a.primitive == Primitive::Protocol {
                continue;
            }
            assert!(
                primitive(&a.name, a.primitive).is_some(),
                "{} ({}) has no CycloneDX primitive in output/cbom.rs",
                a.name,
                a.primitive.as_str()
            );
        }
    }

    #[test]
    fn parameter_sets() {
        assert_eq!(
            parameter_set("ML-KEM", Some("ML-KEM-768")).as_deref(),
            Some("768")
        );
        assert_eq!(
            parameter_set("SLH-DSA", Some("SLH-DSA-SHA2-128s")).as_deref(),
            Some("SHA2-128s")
        );
        assert_eq!(
            parameter_set("AES-128", Some("GCM")).as_deref(),
            Some("128")
        );
        assert_eq!(parameter_set("SHA-256", None).as_deref(), Some("256"));
        assert_eq!(parameter_set("RSA", Some("OAEP with SHA-256")), None);
        assert_eq!(parameter_set("ECDH", Some("P-256")), None);
        assert_eq!(parameter_set("SHA3-384", None).as_deref(), Some("384"));
        assert_eq!(parameter_set("SHA-1", None), None);
    }

    #[test]
    fn nist_levels_follow_the_standards() {
        use ClassicalStatus as C;
        use QuantumStatus as Q;
        let safe = Some(Q::Safe);
        assert_eq!(nist_level("ML-KEM", Some("512"), safe, None), Some(1));
        assert_eq!(nist_level("ML-KEM", Some("768"), safe, None), Some(3));
        assert_eq!(nist_level("ML-KEM", Some("1024"), safe, None), Some(5));
        assert_eq!(nist_level("ML-DSA", Some("44"), safe, None), Some(2));
        assert_eq!(nist_level("ML-DSA", Some("87"), safe, None), Some(5));
        assert_eq!(
            nist_level("SLH-DSA", Some("SHA2-128s"), safe, None),
            Some(1)
        );
        assert_eq!(
            nist_level("SLH-DSA", Some("SHAKE-192f"), safe, None),
            Some(3)
        );
        assert_eq!(
            nist_level("SLH-DSA", Some("SHA2-256f"), safe, None),
            Some(5)
        );
        assert_eq!(nist_level("FN-DSA", Some("512"), safe, None), None);
        assert_eq!(nist_level("HQC", Some("128"), safe, None), None);
        assert_eq!(nist_level("RSA", None, Some(Q::Vulnerable), None), Some(0));
        assert_eq!(
            nist_level("MD5", None, Some(Q::Weakened), Some(C::Broken)),
            Some(0)
        );
        assert_eq!(nist_level("ECB", None, None, Some(C::Broken)), None);
        assert_eq!(nist_level("AES-256", Some("256"), safe, None), Some(5));
        assert_eq!(nist_level("SHA-384", Some("384"), safe, None), Some(4));
        assert_eq!(nist_level("SHA-512", Some("512"), safe, None), None);
        assert_eq!(
            nist_level("X25519MLKEM768", None, Some(Q::Hybrid), None),
            Some(3)
        );
    }

    #[test]
    fn material_types_from_words() {
        assert_eq!(material_type("IV = [REDACTED]").0, "initialization-vector");
        assert_eq!(material_type("fixedNonce = [REDACTED]").0, "nonce");
        assert_eq!(material_type("SALT=[REDACTED]").0, "salt");
        assert_eq!(material_type("aes_key = [REDACTED]").0, "key");
    }
}
