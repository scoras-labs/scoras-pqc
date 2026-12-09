// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Algorithm catalog: canonical names, aliases and classification of the
//! algorithms Scoras PQC reports.
//!
//! The data lives in `catalog/algorithms.toml`, compiled into the binary and
//! validated on first use (and by the tests). Rules say *where* cryptography
//! is; this catalog says *what* it is. When the text a rule matched names a
//! catalog algorithm, the finding takes that algorithm's classification
//! instead of the rule's generic one.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use serde::Deserialize;

use crate::i18n::Lang;
use crate::model::{ClassicalStatus, CryptoAsset, Deadline, Finding, Primitive, QuantumStatus};

/// The catalog as shipped.
pub const SOURCE: &str = include_str!("../catalog/algorithms.toml");

/// Version of the file format.
pub const SCHEMA: u32 = 1;

/// Primitives an algorithm entry may have.
const ALGORITHM_PRIMITIVES: &[Primitive] = &[
    Primitive::KeyEstablishment,
    Primitive::Signature,
    Primitive::Cipher,
    Primitive::CipherMode,
    Primitive::Hash,
    Primitive::Protocol,
];

/// Parts of a token tried when no whole token matches (bounds the work).
const MAX_PARTS: usize = 8;

/// The whole catalog.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema: u32,
    pub sources: BTreeMap<String, Source>,
    pub deadlines: BTreeMap<String, DeadlineDef>,
    #[serde(rename = "algorithm")]
    pub algorithms: Vec<Algorithm>,
}

/// An official document the catalog cites.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub title: String,
    pub url: String,
    /// Date the document was last checked, `YYYY-MM-DD`.
    pub consulted: String,
}

/// A published transition date.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadlineDef {
    pub deprecated_after: u16,
    pub disallowed_after: u16,
    /// Short name of the document, as printed in reports.
    pub source: String,
}

/// Text in each output language.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Localized {
    pub en: String,
    pub pt: String,
}

impl Localized {
    pub fn get(&self, lang: Lang) -> &str {
        match lang {
            Lang::En => &self.en,
            Lang::Pt => &self.pt,
        }
    }
}

/// A spelling that also fixes a parameter, such as `ES256` for ECDSA with
/// P-256 and SHA-256.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variant {
    pub alias: String,
    pub parameter: String,
}

/// One algorithm, for one primitive.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Algorithm {
    pub name: String,
    pub primitive: Primitive,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub variants: Vec<Variant>,
    pub quantum: Option<QuantumStatus>,
    pub classical: Option<ClassicalStatus>,
    pub replacement: Option<Localized>,
    /// Id in [`Catalog::deadlines`].
    pub deadline: Option<String>,
    /// Ids in [`Catalog::sources`].
    pub sources: Vec<String>,
    pub note: Option<Localized>,
    /// Families of the CycloneDX cryptography registry that name this
    /// algorithm. Empty when [`Algorithm::unregistered`] says why.
    #[serde(default)]
    pub registry: Vec<String>,
    /// Why the registry has no family for this algorithm.
    pub unregistered: Option<Localized>,
    /// Object identifier that covers every parameter, in dotted decimal.
    pub oid: Option<String>,
    /// Object identifier per parameter (a `variants` parameter).
    #[serde(default)]
    pub parameter_oids: BTreeMap<String, String>,
}

impl Algorithm {
    /// The object identifier for a parameter: the one that fixes it, else
    /// the one that covers every parameter. `None` when no single identifier
    /// is known, so the CBOM leaves the field out rather than guess.
    pub fn oid_for(&self, parameter: Option<&str>) -> Option<&str> {
        parameter
            .and_then(|p| self.parameter_oids.get(p))
            .or(self.oid.as_ref())
            .map(String::as_str)
    }

    /// The registry family, when exactly one names this algorithm.
    pub fn family(&self) -> Option<&str> {
        match self.registry.as_slice() {
            [one] => Some(one),
            _ => None,
        }
    }

    /// The transition date, if one is published.
    pub fn deadline(&self) -> Option<Deadline> {
        let d = catalog().deadlines.get(self.deadline.as_deref()?)?;
        Some(Deadline {
            deprecated_after: d.deprecated_after,
            disallowed_after: d.disallowed_after,
            source: d.source.clone(),
        })
    }
}

/// A catalog algorithm found in some text, with the parameter the spelling
/// fixed, if any.
#[derive(Debug, Clone, Copy)]
pub struct Resolved {
    pub algorithm: &'static Algorithm,
    pub parameter: Option<&'static str>,
}

impl Resolved {
    /// The object identifier of the algorithm with the parameter the
    /// spelling fixed.
    pub fn oid(&self) -> Option<&'static str> {
        self.algorithm.oid_for(self.parameter)
    }

    /// Give `f` this algorithm's name, parameter, statuses and deadline, and
    /// its replacement when it has one.
    pub fn apply(&self, f: &mut Finding) {
        let a = self.algorithm;
        let asset = f.asset.get_or_insert(CryptoAsset {
            primitive: a.primitive,
            algorithm: None,
            parameter: None,
        });
        asset.algorithm = Some(a.name.clone());
        asset.parameter = self.parameter.map(str::to_string);
        f.quantum_status = a.quantum;
        f.classical_status = a.classical;
        if let Some(r) = &a.replacement {
            f.replacement = Some(r.en.clone());
        }
        f.deadline = a.deadline();
    }
}

/// A parsed, validated catalog with its alias index.
#[derive(Debug)]
pub struct Loaded {
    pub catalog: Catalog,
    /// (primitive, normalized alias) to (algorithm index, variant index).
    index: HashMap<(Primitive, String), (usize, Option<usize>)>,
}

static LOADED: LazyLock<Loaded> = LazyLock::new(|| {
    load(SOURCE).unwrap_or_else(|e| panic!("built-in algorithm catalog is invalid: {e}"))
});

/// The built-in catalog.
pub fn catalog() -> &'static Catalog {
    &LOADED.catalog
}

/// The catalog entry for a name and primitive (the canonical name, not an
/// alias).
pub fn algorithm(name: &str, primitive: Primitive) -> Option<&'static Algorithm> {
    catalog()
        .algorithms
        .iter()
        .find(|a| a.primitive == primitive && a.name == name)
}

/// Lowercase ASCII letters and digits only: `SHA-1`, `sha1` and `SHA_1` are
/// the same alias.
pub fn normalize(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// Dotted decimal with at least three arcs, the first 0, 1 or 2.
fn is_oid(s: &str) -> bool {
    let arcs: Vec<&str> = s.split('.').collect();
    arcs.len() >= 3
        && matches!(arcs[0], "0" | "1" | "2")
        && arcs
            .iter()
            .all(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse and validate a catalog.
pub fn load(text: &str) -> Result<Loaded, String> {
    let catalog: Catalog = toml::from_str(text).map_err(|e| e.to_string())?;
    if catalog.schema != SCHEMA {
        return Err(format!("schema {} is not {SCHEMA}", catalog.schema));
    }
    for (id, s) in &catalog.sources {
        if !s.url.starts_with("https://") || s.title.is_empty() || !is_date(&s.consulted) {
            return Err(format!(
                "source {id}: needs a title, an https url and a YYYY-MM-DD date"
            ));
        }
    }
    for (id, d) in &catalog.deadlines {
        if d.deprecated_after > d.disallowed_after || d.source.is_empty() {
            return Err(format!("deadline {id}: dates out of order or no source"));
        }
    }
    let mut index = HashMap::new();
    for (i, a) in catalog.algorithms.iter().enumerate() {
        let who = format!("{} ({})", a.name, a.primitive.as_str());
        if !ALGORITHM_PRIMITIVES.contains(&a.primitive) {
            return Err(format!("{who}: primitive not allowed in the catalog"));
        }
        if a.sources.is_empty() {
            return Err(format!("{who}: cites no source"));
        }
        if let Some(s) = a.sources.iter().find(|s| !catalog.sources.contains_key(*s)) {
            return Err(format!("{who}: unknown source {s}"));
        }
        match &a.deadline {
            Some(d) if !catalog.deadlines.contains_key(d) => {
                return Err(format!("{who}: unknown deadline {d}"));
            }
            Some(_) if a.quantum != Some(QuantumStatus::Vulnerable) => {
                return Err(format!(
                    "{who}: only quantum-vulnerable algorithms have a deadline"
                ));
            }
            _ => {}
        }
        if a.quantum == Some(QuantumStatus::Vulnerable) {
            if a.replacement.is_none() {
                return Err(format!("{who}: vulnerable without a replacement"));
            }
            let retired = matches!(
                a.classical,
                Some(ClassicalStatus::Deprecated | ClassicalStatus::Broken)
            );
            if a.deadline.is_none() && !retired {
                return Err(format!("{who}: vulnerable without a deadline"));
            }
        }
        if let Some(p) = a
            .parameter_oids
            .keys()
            .find(|p| !a.variants.iter().any(|v| &v.parameter == *p))
        {
            return Err(format!(
                "{who}: parameter_oids names {p:?}, which no variant fixes"
            ));
        }
        for oid in a.oid.iter().chain(a.parameter_oids.values()) {
            if !is_oid(oid) {
                return Err(format!("{who}: {oid:?} is not a dotted-decimal OID"));
            }
        }
        let spellings = std::iter::once((a.name.as_str(), None))
            .chain(a.aliases.iter().map(|s| (s.as_str(), None)))
            .chain(
                a.variants
                    .iter()
                    .enumerate()
                    .map(|(v, x)| (x.alias.as_str(), Some(v))),
            );
        for (spelling, variant) in spellings {
            let key = normalize(spelling);
            if key.is_empty() {
                return Err(format!("{who}: empty alias"));
            }
            if let Some((j, _)) = index.insert((a.primitive, key), (i, variant)) {
                return Err(format!(
                    "{who}: alias {spelling:?} already names {}",
                    catalog.algorithms[j].name
                ));
            }
        }
    }
    Ok(Loaded { catalog, index })
}

/// The algorithm a name denotes for a primitive, by exact (normalized) alias.
pub fn lookup(name: &str, primitive: Primitive) -> Option<Resolved> {
    lookup_in(&LOADED, name, primitive)
}

/// [`lookup`] under every primitive an algorithm may have, in catalog order.
pub fn lookup_any(name: &str) -> Option<Resolved> {
    ALGORITHM_PRIMITIVES
        .iter()
        .find_map(|p| lookup_in(&LOADED, name, *p))
}

fn lookup_in(l: &'static Loaded, name: &str, primitive: Primitive) -> Option<Resolved> {
    let key = normalize(name);
    if key.is_empty() {
        return None;
    }
    let &(i, v) = l.index.get(&(primitive, key))?;
    let algorithm = &l.catalog.algorithms[i];
    Some(Resolved {
        algorithm,
        parameter: v.map(|v| algorithm.variants[v].parameter.as_str()),
    })
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// The first catalog algorithm of `primitive` named in `text`.
///
/// Whole tokens are tried first, left to right (`ssh-keygen -f id_rsa -t
/// ecdsa` is ECDSA). Then the parts of each token split at `_` and `.`,
/// longest run first and rightmost first, so `EVP_des_ede3_cbc` is 3DES,
/// `PROTOCOL_TLSv1_1` is TLS 1.1 and `ecdh.X25519` is X25519.
pub fn resolve(text: &str, primitive: Primitive) -> Option<Resolved> {
    let tokens: Vec<&str> = text
        .split(|c: char| !(c.is_ascii() && is_token_byte(c as u8)))
        .filter(|t| !t.is_empty())
        .collect();
    if let Some(r) = tokens.iter().find_map(|t| lookup(t, primitive)) {
        return Some(r);
    }
    for t in &tokens {
        let parts: Vec<&str> = t
            .split(['_', '.'])
            .filter(|p| !p.is_empty())
            .take(MAX_PARTS)
            .collect();
        for len in (1..parts.len()).rev() {
            for start in (0..=parts.len() - len).rev() {
                if let Some(r) = lookup(&parts[start..start + len].concat(), primitive) {
                    return Some(r);
                }
            }
        }
    }
    None
}

/// [`resolve`] on a regex match within `line`, widened to whole tokens so
/// that a match on `RSA-OAEP` inside `RSA-OAEP-256` sees the full name.
/// Without a primitive (rules about post-quantum adoption, which cover key
/// establishment and signatures), every primitive is tried in catalog order.
pub fn resolve_match(
    line: &str,
    start: usize,
    end: usize,
    primitive: Option<Primitive>,
) -> Option<Resolved> {
    let b = line.as_bytes();
    let (mut s, mut e) = (start, end);
    // Token bytes are ASCII, so these stay on character boundaries.
    while s > 0 && is_token_byte(b[s - 1]) {
        s -= 1;
    }
    while e < b.len() && is_token_byte(b[e]) {
        e += 1;
    }
    let text = &line[s..e];
    match primitive {
        Some(p) => resolve(text, p),
        None => ALGORITHM_PRIMITIVES.iter().find_map(|p| resolve(text, *p)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{IR_8547_DATES, RULES};

    fn leak(l: Loaded) -> &'static Loaded {
        Box::leak(Box::new(l))
    }

    #[test]
    fn built_in_catalog_is_valid() {
        let c = catalog();
        assert!(c.algorithms.len() >= 40);
        // Every source is cited by some algorithm.
        for id in c.sources.keys() {
            assert!(
                c.algorithms.iter().any(|a| a.sources.contains(id)),
                "source {id} is never cited"
            );
        }
    }

    #[test]
    fn every_algorithm_is_registered_or_justified() {
        for a in &catalog().algorithms {
            let who = format!("{} ({})", a.name, a.primitive.as_str());
            assert!(
                a.registry.is_empty() != a.unregistered.is_none(),
                "{who}: name a `registry` family or give an `unregistered` reason, not both or neither"
            );
        }
    }

    #[test]
    fn object_identifiers_are_dotted_decimal() {
        let ok = |s: &str| {
            let arcs: Vec<&str> = s.split('.').collect();
            arcs.len() >= 3
                && arcs
                    .iter()
                    .all(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()))
                && matches!(arcs[0], "0" | "1" | "2")
        };
        for a in &catalog().algorithms {
            for oid in a.oid.iter().chain(a.parameter_oids.values()) {
                assert!(ok(oid), "{}: {oid:?} is not an OID", a.name);
            }
            for p in a.parameter_oids.keys() {
                assert!(
                    a.variants.iter().any(|v| &v.parameter == p),
                    "{}: parameter_oids names {p:?}, which no variant fixes",
                    a.name
                );
            }
        }
    }

    #[test]
    fn object_identifier_follows_the_parameter() {
        let r = lookup("MLKEM768", Primitive::KeyEstablishment).unwrap();
        assert_eq!(r.oid(), Some("2.16.840.1.101.3.4.4.2"));
        let r = lookup("ML-KEM", Primitive::KeyEstablishment).unwrap();
        assert_eq!(r.oid(), None);
        let r = lookup("sha1", Primitive::Hash).unwrap();
        assert_eq!(r.oid(), Some("1.3.14.3.2.26"));
    }

    #[test]
    fn deadline_matches_the_rule_catalog() {
        let d = &catalog().deadlines["ir8547"];
        assert_eq!(d.deprecated_after, IR_8547_DATES.deprecated_after);
        assert_eq!(d.disallowed_after, IR_8547_DATES.disallowed_after);
        assert_eq!(d.source, IR_8547_DATES.source);
    }

    #[test]
    fn rules_naming_one_algorithm_agree_with_it() {
        for r in RULES {
            let (Some(name), Some(p)) = (r.algorithm, r.primitive) else {
                continue;
            };
            let a = lookup(name, p)
                .unwrap_or_else(|| panic!("{}: {name} not in the catalog", r.id))
                .algorithm;
            assert_eq!(a.name, name, "{}", r.id);
            assert_eq!(a.quantum, r.quantum, "{}", r.id);
            assert_eq!(a.classical, r.classical, "{}", r.id);
            assert_eq!(a.deadline.is_some(), r.deadline.is_some(), "{}", r.id);
        }
    }

    #[test]
    fn resolves_names_aliases_and_variants() {
        use Primitive::*;
        let cases: &[(&str, Primitive, &str, Option<&str>)] = &[
            ("RS256", Signature, "RSA", Some("PKCS #1 v1.5 with SHA-256")),
            ("ps512", Signature, "RSA", Some("PSS with SHA-512")),
            ("ES256", Signature, "ECDSA", Some("P-256 with SHA-256")),
            (
                "RSA-OAEP-256",
                KeyEstablishment,
                "RSA",
                Some("OAEP with SHA-256"),
            ),
            (
                "ECDH-ES",
                KeyEstablishment,
                "ECDH",
                Some("ephemeral-static"),
            ),
            ("secp256r1", KeyEstablishment, "ECDH", Some("P-256")),
            ("secp256r1", Signature, "ECDSA", Some("P-256")),
            ("X25519", KeyEstablishment, "X25519", None),
            ("X25519MLKEM768", KeyEstablishment, "X25519MLKEM768", None),
            ("MLKEM768", KeyEstablishment, "ML-KEM", Some("ML-KEM-768")),
            ("sha1", Hash, "SHA-1", None),
            ("SHA_1", Hash, "SHA-1", None),
            ("DESede", Cipher, "3DES", None),
            ("TLSv1.1", Protocol, "TLS 1.1", None),
            ("VersionTLS10", Protocol, "TLS 1.0", None),
        ];
        for &(text, p, name, param) in cases {
            let r = lookup(text, p).unwrap_or_else(|| panic!("{text} not found"));
            assert_eq!(r.algorithm.name, name, "{text}");
            assert_eq!(r.parameter, param, "{text}");
        }
        // The primitive matters, and unknown names stay unknown.
        assert!(lookup("RS256", KeyEstablishment).is_none());
        assert!(lookup("MD5", Cipher).is_none());
        assert!(lookup("rot13", Cipher).is_none());
        assert!(lookup("", Hash).is_none());
    }

    #[test]
    fn resolves_inside_code() {
        use Primitive::*;
        let cases: &[(&str, Primitive, &str)] = &[
            ("ssh-keygen -f ~/.ssh/id_rsa -t ecdsa", Signature, "ECDSA"),
            ("rsa.generate_private_key", KeyEstablishment, "RSA"),
            ("EVP_PKEY_RSA", KeyEstablishment, "RSA"),
            ("EVP_des_ede3_cbc", Cipher, "3DES"),
            ("EVP_des_cbc", Cipher, "DES"),
            ("PROTOCOL_TLSv1_1", Protocol, "TLS 1.1"),
            ("PROTOCOL_TLSv1", Protocol, "TLS 1.0"),
            ("ecdh.X25519()", KeyEstablishment, "X25519"),
            ("ecdh.P256()", KeyEstablishment, "ECDH"),
            ("hashlib.md5(data)", Hash, "MD5"),
            (
                r#"Cipher.getInstance("DESede/CBC/PKCS5Padding")"#,
                Cipher,
                "3DES",
            ),
            ("AES.MODE_ECB", CipherMode, "ECB"),
            ("ed25519_dalek::SigningKey", Signature, "EdDSA"),
        ];
        for &(text, p, name) in cases {
            let r = resolve(text, p).unwrap_or_else(|| panic!("nothing in {text}"));
            assert_eq!(r.algorithm.name, name, "{text}");
        }
        assert!(resolve("createDiffieHellmanFoo", KeyEstablishment).is_none());
        assert!(resolve("key_size=2048", KeyEstablishment).is_none());
    }

    #[test]
    fn match_is_widened_to_whole_tokens() {
        let line = r#"enc = jwe(alg="RSA-OAEP-256")"#;
        let start = line.find("RSA-OAEP").unwrap();
        let r = resolve_match(
            line,
            start,
            start + "RSA-OAEP".len(),
            Some(Primitive::KeyEstablishment),
        )
        .unwrap();
        assert_eq!(r.parameter, Some("OAEP with SHA-256"));
        // Without a primitive, every primitive is tried.
        let line = "sig = oqs.Signature('Falcon-1024')";
        let start = line.find("Falcon").unwrap();
        let r = resolve_match(line, start, start + 11, None).unwrap();
        assert_eq!(r.algorithm.name, "FN-DSA");
        assert_eq!(r.algorithm.primitive, Primitive::Signature);
        assert_eq!(r.parameter, Some("FN-DSA-1024"));
    }

    #[test]
    fn apply_sets_the_classification() {
        use crate::model::{Category, Severity};
        let mut f = crate::catalog::expect("weak-hash").finding("sha1(x)".into());
        lookup("SHA-1", Primitive::Hash).unwrap().apply(&mut f);
        let asset = f.asset.as_ref().unwrap();
        assert_eq!(asset.algorithm.as_deref(), Some("SHA-1"));
        assert_eq!(f.classical_status, Some(ClassicalStatus::Broken));
        assert_eq!(f.quantum_status, Some(QuantumStatus::Weakened));
        // DSA: vulnerable, already retired, no IR 8547 deadline of its own.
        let mut g = Finding::new(
            "x",
            Category::QuantumVulnerable,
            Severity::High,
            String::new(),
        );
        lookup("ssh-dss", Primitive::Signature)
            .unwrap()
            .apply(&mut g);
        assert_eq!(g.asset.as_ref().unwrap().primitive, Primitive::Signature);
        assert_eq!(g.classical_status, Some(ClassicalStatus::Deprecated));
        assert!(g.deadline.is_none());
        assert!(g.replacement.as_deref().unwrap().contains("ML-DSA-65"));
    }

    const HEAD: &str = r#"
        schema = 1
        [sources.a]
        title = "A"
        url = "https://example.org/a"
        consulted = "2026-12-06"
        [deadlines.d]
        deprecated_after = 2030
        disallowed_after = 2035
        source = "A"
    "#;

    fn with(algorithms: &str) -> Result<Loaded, String> {
        load(&format!("{HEAD}\n{algorithms}"))
    }

    #[test]
    fn a_minimal_catalog_loads() {
        let l = leak(
            with(
                r#"
                [[algorithm]]
                name = "Foo-1"
                primitive = "hash"
                aliases = ["Foo-One"]
                classical = "broken"
                sources = ["a"]
                "#,
            )
            .unwrap(),
        );
        assert_eq!(
            lookup_in(l, "foo_one", Primitive::Hash)
                .unwrap()
                .algorithm
                .name,
            "Foo-1"
        );
    }

    #[test]
    fn invalid_catalogs_are_rejected() {
        let bad = [
            // Duplicate alias within one primitive (after normalization).
            r#"[[algorithm]]
               name = "A-1"
               primitive = "hash"
               sources = ["a"]
               [[algorithm]]
               name = "B"
               primitive = "hash"
               aliases = ["a_1"]
               sources = ["a"]"#,
            // Alias repeating the name.
            r#"[[algorithm]]
               name = "A"
               primitive = "hash"
               aliases = ["a"]
               sources = ["a"]"#,
            // No source, unknown source.
            r#"[[algorithm]]
               name = "A"
               primitive = "hash"
               sources = []"#,
            r#"[[algorithm]]
               name = "A"
               primitive = "hash"
               sources = ["nope"]"#,
            // Deadline on something not vulnerable; vulnerable without a
            // replacement; vulnerable without a deadline while acceptable.
            r#"[[algorithm]]
               name = "A"
               primitive = "signature"
               quantum = "safe"
               deadline = "d"
               sources = ["a"]"#,
            r#"[[algorithm]]
               name = "A"
               primitive = "signature"
               quantum = "vulnerable"
               deadline = "d"
               sources = ["a"]"#,
            r#"[[algorithm]]
               name = "A"
               primitive = "signature"
               quantum = "vulnerable"
               classical = "acceptable"
               replacement = { en = "B", pt = "B" }
               sources = ["a"]"#,
            // A primitive that is not an algorithm, and an unknown field.
            r#"[[algorithm]]
               name = "A"
               primitive = "credential"
               sources = ["a"]"#,
            r#"[[algorithm]]
               name = "A"
               primitive = "hash"
               sources = ["a"]
               colour = "red""#,
        ];
        for b in bad {
            assert!(with(b).is_err(), "accepted:\n{b}");
        }
        assert!(load("schema = 2\nsources = {}\ndeadlines = {}\nalgorithm = []").is_err());
    }
}
