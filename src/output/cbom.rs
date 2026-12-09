// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! CycloneDX cryptography bill of materials (CBOM), version 1.6 or 1.7.
//! An inventory of the cryptographic assets a scan found, with where it found
//! them. Post-quantum assets are components like any other; there is no
//! `vulnerabilities` section. docs/CBOM.md describes the mapping.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest::{Context, SHA256};
use serde_json::{Map, Value, json};

use super::{CbomSpec, DISCLAIMER, ScanReport, quantum_rank};
use crate::algorithms::{self, Resolved};
use crate::model::{
    Category, Certificate, CertificateKind, ClassicalStatus, Confidence, Detection, Finding,
    Primitive, QuantumStatus, Severity,
};
use crate::report::Merged;
use crate::tls::HostSummary;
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
    let occurrences: Vec<Value> = a.findings.iter().map(|f| occurrence(f)).collect();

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
            "evidence": { "occurrences": occurrences },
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
        "evidence": { "occurrences": occurrences },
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
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/related-crypto-material/{kind}-{short}"),
        "name": name,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": rp,
        },
        "evidence": { "occurrences": [occurrence(f)] },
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
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/certificate/{short}"),
        "name": c.subject.as_deref().unwrap_or("X.509 certificate"),
        "cryptoProperties": { "assetType": "certificate", "certificateProperties": cp },
        "evidence": { "occurrences": [occurrence(f)] },
        "properties": props,
    })
}

/// `urn:uuid:` from a SHA-256 of the run, formatted as a version 8 UUID.
fn serial_number(r: &ScanReport<'_>) -> String {
    let mut ctx = Context::new(&SHA256);
    ctx.update(r.generated_at.as_bytes());
    ctx.update(&[0]);
    ctx.update(r.root.as_bytes());
    for f in r.findings {
        ctx.update(&[0]);
        ctx.update(f.fingerprint.as_bytes());
    }
    urn_uuid(ctx)
}

fn urn_uuid(ctx: Context) -> String {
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
    build(findings, spec).components
}

/// A certificate component and what it links to.
struct CertLink {
    /// Fingerprint of the finding the certificate comes from.
    fingerprint: String,
    bom_ref: String,
    /// bom-ref of the algorithm component of its key.
    key_ref: Option<String>,
}

/// The components of a CBOM, and the references that tie them to findings.
struct Built {
    components: Vec<Value>,
    /// bom-ref of the algorithm component each finding contributed to, by
    /// the finding's fingerprint.
    algorithms: BTreeMap<String, String>,
    certificates: Vec<CertLink>,
}

fn build(findings: &[Finding], spec: CbomSpec) -> Built {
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
    let mut algorithms = BTreeMap::new();
    for (k, a) in &assets {
        for f in &a.findings {
            algorithms.insert(f.fingerprint.clone(), refs[k].clone());
        }
    }
    let first_certificate = out.len();
    let mut links: Vec<(String, Option<String>)> = Vec::new();
    for (f, c, key) in certificates {
        let r = key.and_then(|k| refs.get(&k)).map(String::as_str);
        out.push(certificate_component(f, c, r, spec));
        links.push((f.fingerprint.clone(), r.map(str::to_string)));
    }
    out.extend(material.into_iter().map(material_component));
    unique_refs(&mut out);
    let certificates = links
        .into_iter()
        .enumerate()
        .map(|(i, (fingerprint, key_ref))| CertLink {
            fingerprint,
            bom_ref: out[first_certificate + i]["bom-ref"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            key_ref,
        })
        .collect();
    Built {
        components: out,
        algorithms,
        certificates,
    }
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

/// Rule id of the assets taken from a `tls` endpoint summary (the negotiated
/// group, the certificate key and its signature), not from a catalog rule.
const ENDPOINT_RULE: &str = "tls-probe";

/// The location of an endpoint in occurrences.
fn endpoint_location(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("tls://[{host}]:{port}")
    } else {
        format!("tls://{host}:{port}")
    }
}

/// The key of a certificate as `tls` names it (`RSA-2048`, `ECDSA P-256`,
/// `Ed25519`, `ML-DSA-65`) as a catalog algorithm and parameter.
fn endpoint_key(name: &str) -> Option<(Resolved, Option<String>)> {
    if let Some(bits) = name.strip_prefix("RSA-")
        && !bits.is_empty()
        && bits.bytes().all(|b| b.is_ascii_digit())
    {
        return algorithms::lookup("RSA", Primitive::Signature).map(|r| (r, Some(bits.into())));
    }
    algorithms::lookup(name, Primitive::Signature)
        .or_else(|| algorithms::lookup_any(name))
        .map(|r| (r, None))
}

/// A finding that stands for an asset of an endpoint.
fn endpoint_finding(host: &str, port: u16, evidence: String) -> Finding {
    let mut f = Finding::new(
        ENDPOINT_RULE,
        Category::TlsEndpoint,
        Severity::Info,
        evidence,
    );
    f.file = Some(endpoint_location(host, port));
    f.host = Some(host.to_string());
    f.port = Some(port);
    f.confidence = Confidence::High;
    f.detection = Detection::Network;
    f
}

/// The signature algorithm of a certificate as a finding of its own, so that
/// it becomes an algorithm component like any other.
fn signature_finding(cert: &Finding) -> Option<Finding> {
    let name = cert.certificate.as_ref()?.signature_algorithm.as_deref()?;
    let r = algorithms::lookup(name, Primitive::Signature)?;
    let mut f = cert.clone();
    f.certificate = None;
    f.asset = None;
    r.apply(&mut f);
    f.fingerprint = format!("{}#signature", cert.fingerprint);
    Some(f)
}

/// What an endpoint contributed, to link its protocol afterwards.
struct EndpointAssets<'a> {
    summary: &'a HostSummary,
    key_exchange: Option<String>,
    certificate: Option<String>,
}

/// The consolidated CBOM of `report`: the components of every `scan` and
/// `cert` finding, the protocol, certificate, key and signature algorithm of
/// every reachable `tls` endpoint, and the `dependencies` that tie them.
pub fn report(m: &Merged, spec: CbomSpec) -> String {
    let mut all: Vec<Finding> = m
        .findings
        .iter()
        .filter(|f| f.file.is_some())
        .cloned()
        .collect();

    // Endpoint assets as findings, so one code path builds every component.
    let mut synthetic: Vec<Finding> = Vec::new();
    // Per reachable endpoint: index of its key exchange and certificate.
    let mut tags: Vec<(Option<usize>, Option<usize>)> = Vec::new();
    let reachable: Vec<&HostSummary> = m.endpoints.iter().filter(|e| e.reachable()).collect();
    for e in &reachable {
        let mut kex = None;
        if let Some(r) = algorithms::lookup(&e.key_exchange, Primitive::KeyEstablishment) {
            let mut f = endpoint_finding(
                &e.host,
                e.port,
                format!("negotiated {} ({})", e.key_exchange, e.tls_version),
            );
            r.apply(&mut f);
            synthetic.push(f);
            kex = Some(synthetic.len() - 1);
        }
        let mut cert = None;
        if let Some((r, parameter)) = endpoint_key(&e.cert_key) {
            let mut f =
                endpoint_finding(&e.host, e.port, format!("certificate key {}", e.cert_key));
            r.apply(&mut f);
            if let (Some(a), Some(p)) = (f.asset.as_mut(), parameter) {
                a.parameter = Some(p);
            }
            f.certificate = Some(Certificate {
                kind: CertificateKind::Certificate,
                format: "X.509".into(),
                subject: None,
                issuer: Some(e.cert_issuer.clone()).filter(|i| !i.is_empty()),
                serial_number: None,
                not_before: None,
                not_after: None,
                signature_algorithm: Some(e.cert_signature.clone()).filter(|s| !s.is_empty()),
            });
            synthetic.push(f);
            cert = Some(synthetic.len() - 1);
        }
        tags.push((kex, cert));
    }
    crate::fingerprint::assign(&mut synthetic);
    all.extend(synthetic.iter().cloned());
    let signatures: Vec<Finding> = all.iter().filter_map(signature_finding).collect();
    all.extend(signatures);

    let mut built = build(&all, spec);

    // Certificates name their signature algorithm; the graph ties each to
    // its key and signature algorithm.
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for link in &built.certificates {
        let sig = built
            .algorithms
            .get(&format!("{}#signature", link.fingerprint))
            .cloned();
        if let Some(sig) = &sig
            && let Some(c) = built
                .components
                .iter_mut()
                .find(|c| c["bom-ref"] == link.bom_ref.as_str())
        {
            c["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"] = json!(sig);
        }
        let entry = deps.entry(link.bom_ref.clone()).or_default();
        entry.extend(link.key_ref.iter().cloned());
        entry.extend(sig);
    }

    // One protocol component per reachable endpoint.
    let by_fp: BTreeMap<&str, &CertLink> = built
        .certificates
        .iter()
        .map(|l| (l.fingerprint.as_str(), l))
        .collect();
    let endpoints: Vec<EndpointAssets<'_>> = reachable
        .iter()
        .zip(&tags)
        .map(|(e, (kex, cert))| EndpointAssets {
            summary: e,
            key_exchange: kex
                .and_then(|i| built.algorithms.get(&synthetic[i].fingerprint))
                .cloned(),
            certificate: cert
                .and_then(|i| by_fp.get(synthetic[i].fingerprint.as_str()))
                .map(|l| l.bom_ref.clone()),
        })
        .collect();
    let first_protocol = built.components.len();
    for a in &endpoints {
        built.components.push(endpoint_protocol(a.summary));
    }
    unique_refs(&mut built.components);
    for (i, a) in endpoints.iter().enumerate() {
        let r = built.components[first_protocol + i]["bom-ref"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let entry = deps.entry(r).or_default();
        entry.extend(a.certificate.iter().cloned());
        entry.extend(a.key_exchange.iter().cloned());
    }

    let dependencies: Vec<Value> = deps
        .into_iter()
        .filter(|(_, d)| !d.is_empty())
        .map(|(r, d)| json!({ "ref": r, "dependsOn": d.into_iter().collect::<Vec<_>>() }))
        .collect();

    let mut ctx = Context::new(&SHA256);
    ctx.update(m.generated_at.as_bytes());
    for i in &m.inputs {
        ctx.update(&[0]);
        ctx.update(i.file.as_bytes());
    }
    for f in &all {
        ctx.update(&[0]);
        ctx.update(f.fingerprint.as_bytes());
    }
    let inputs = m
        .inputs
        .iter()
        .map(|i| i.file.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let bom = json!({
        "$schema": format!("http://cyclonedx.org/schema/bom-{}.schema.json", spec.as_str()),
        "bomFormat": "CycloneDX",
        "specVersion": spec.as_str(),
        "serialNumber": urn_uuid(ctx),
        "version": 1,
        "metadata": {
            "timestamp": m.generated_at,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": TOOL_NAME,
                    "version": VERSION,
                    "publisher": VENDOR,
                    "externalReferences": [{ "type": "website", "url": REPO_URL }],
                }]
            },
            "properties": [
                property("disclaimer", DISCLAIMER),
                property("inputs", inputs),
            ],
        },
        "components": built.components,
        "dependencies": dependencies,
    });
    let mut s = serde_json::to_string_pretty(&bom).expect("CBOM serializes");
    s.push('\n');
    s
}

/// The protocol an endpoint negotiated.
fn endpoint_protocol(e: &HostSummary) -> Value {
    let (kind, version) = match e.tls_version.split_once(' ') {
        Some(("TLS", v)) => ("tls", v),
        Some((_, v)) => ("other", v),
        None => ("other", ""),
    };
    let shown = if e.host.contains(':') {
        format!("[{}]", e.host)
    } else {
        e.host.clone()
    };
    let name = format!("{} {shown}:{}", e.tls_version, e.port);
    let mut pp = Map::new();
    pp.insert("type".into(), json!(kind));
    if !version.is_empty() {
        pp.insert("version".into(), json!(version));
    }
    if !e.cipher_suite.is_empty() {
        pp.insert("cipherSuites".into(), json!([{ "name": e.cipher_suite }]));
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/protocol/{}", slug(&format!("{} {} {}", e.tls_version, e.host, e.port))),
        "name": name,
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp },
        "evidence": { "occurrences": [{
            "location": endpoint_location(&e.host, e.port),
            "additionalContext": format!("{}, key exchange {}", e.tls_version, e.key_exchange),
        }] },
        "properties": [
            property("confidence", "high"),
            property("detection", "network"),
            property("category", e.category.as_str()),
            property("hybrid", e.hybrid.to_string()),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
