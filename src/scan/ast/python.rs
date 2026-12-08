// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Python: calls to `cryptography`, `pycryptodome` (`Crypto` and
//! `Cryptodome`) and `hashlib`, resolved through the file's imports. A call
//! counts only when its first name was bound by an import, so a local
//! variable called `rsa` or a method on an unrelated object is not a finding.
//! Literal parameters are read from the call: key size, curve, cipher mode,
//! RSA padding, the hash name of `hashlib.new` and `usedforsecurity=False`.

use std::collections::HashMap;
use std::sync::LazyLock;

use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator};

use super::{
    Analysis, Detector, MAX_AST_BYTES, Matches, Site, call_lines, curve, finding, hash_usage,
    literal, sha, weak_hash,
};
use crate::model::{Context, Finding};

/// The Python detector.
pub struct Python;

static LANGUAGE: LazyLock<Language> = LazyLock::new(|| tree_sitter_python::LANGUAGE.into());

static QUERY: LazyLock<Query> = LazyLock::new(|| {
    Query::new(&LANGUAGE, include_str!("../../../queries/python.scm"))
        .expect("queries/python.scm compiles")
});

struct Captures {
    import_module: u32,
    import_alias: u32,
    from_module: u32,
    from_name: u32,
    from_alias: u32,
    call: u32,
    call_function: u32,
    call_arguments: u32,
    noncode: u32,
}

static CAP: LazyLock<Captures> = LazyLock::new(|| {
    let i = |name: &str| {
        QUERY
            .capture_index_for_name(name)
            .unwrap_or_else(|| panic!("queries/python.scm has no @{name}"))
    };
    Captures {
        import_module: i("import.module"),
        import_alias: i("import.alias"),
        from_module: i("from.module"),
        from_name: i("from.name"),
        from_alias: i("from.alias"),
        call: i("call"),
        call_function: i("call.function"),
        call_arguments: i("call.arguments"),
        noncode: i("noncode"),
    }
});

/// What to read from a call's arguments.
#[derive(Clone, Copy)]
enum Param {
    None,
    /// Always this parameter (`Ed25519PrivateKey`).
    Fixed(&'static str),
    /// An integer key size: position, keyword.
    KeySize(Option<usize>, &'static str),
    /// A curve: position, keyword.
    Curve(Option<usize>, &'static str),
}

/// A call that is a finding: the resolved name, the rule, the catalog
/// algorithm and what to read from the arguments.
struct Spec {
    call: &'static str,
    rule: &'static str,
    algorithm: &'static str,
    param: Param,
}

const fn spec(
    call: &'static str,
    rule: &'static str,
    algorithm: &'static str,
    param: Param,
) -> Spec {
    Spec {
        call,
        rule,
        algorithm,
        param,
    }
}

static SPECS: &[Spec] = &[
    // cryptography: asymmetric.
    spec(
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        "rsa",
        "RSA",
        Param::KeySize(Some(1), "key_size"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key",
        "ecdsa-eddsa-dsa",
        "DSA",
        Param::KeySize(Some(0), "key_size"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.dsa.generate_parameters",
        "ecdsa-eddsa-dsa",
        "DSA",
        Param::KeySize(Some(0), "key_size"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
        "ecdsa-eddsa-dsa",
        "ECDSA",
        Param::Curve(Some(0), "curve"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ec.derive_private_key",
        "ecdsa-eddsa-dsa",
        "ECDSA",
        Param::Curve(Some(1), "curve"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ec.ECDSA",
        "ecdsa-eddsa-dsa",
        "ECDSA",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ec.ECDH",
        "ecdh-dh",
        "ECDH",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.dh.generate_parameters",
        "ecdh-dh",
        "DH",
        Param::KeySize(Some(1), "key_size"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate",
        "ecdh-dh",
        "X25519",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.from_private_bytes",
        "ecdh-dh",
        "X25519",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.x448.X448PrivateKey.generate",
        "ecdh-dh",
        "X448",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate",
        "ecdsa-eddsa-dsa",
        "EdDSA",
        Param::Fixed("Ed25519"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.from_private_bytes",
        "ecdsa-eddsa-dsa",
        "EdDSA",
        Param::Fixed("Ed25519"),
    ),
    spec(
        "cryptography.hazmat.primitives.asymmetric.ed448.Ed448PrivateKey.generate",
        "ecdsa-eddsa-dsa",
        "EdDSA",
        Param::Fixed("Ed448"),
    ),
    // cryptography: hashes, ciphers, modes.
    spec(
        "cryptography.hazmat.primitives.hashes.MD5",
        "weak-hash",
        "MD5",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.hashes.SHA1",
        "weak-hash",
        "SHA-1",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
        "weak-cipher",
        "3DES",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
        "weak-cipher",
        "RC4",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
        "weak-cipher",
        "Blowfish",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES",
        "weak-cipher",
        "3DES",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.decrepit.ciphers.algorithms.ARC4",
        "weak-cipher",
        "RC4",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.decrepit.ciphers.algorithms.Blowfish",
        "weak-cipher",
        "Blowfish",
        Param::None,
    ),
    spec(
        "cryptography.hazmat.primitives.ciphers.modes.ECB",
        "ecb-mode",
        "ECB",
        Param::None,
    ),
    // hashlib (hashlib.new is handled apart: the name is an argument).
    spec("hashlib.md5", "weak-hash", "MD5", Param::None),
    spec("hashlib.sha1", "weak-hash", "SHA-1", Param::None),
    // pycryptodome.
    spec("Crypto.Hash.MD5.new", "weak-hash", "MD5", Param::None),
    spec("Crypto.Hash.MD4.new", "weak-hash", "MD4", Param::None),
    spec("Crypto.Hash.SHA1.new", "weak-hash", "SHA-1", Param::None),
    spec("Crypto.Hash.SHA.new", "weak-hash", "SHA-1", Param::None),
    spec(
        "Crypto.PublicKey.RSA.generate",
        "rsa",
        "RSA",
        Param::KeySize(Some(0), "bits"),
    ),
    // PyNaCl: the boxes are X25519, the signatures Ed25519.
    spec(
        "nacl.public.PrivateKey.generate",
        "ecdh-dh",
        "X25519",
        Param::None,
    ),
    spec("nacl.public.PrivateKey", "ecdh-dh", "X25519", Param::None),
    spec("nacl.public.Box", "ecdh-dh", "X25519", Param::None),
    spec("nacl.public.SealedBox", "ecdh-dh", "X25519", Param::None),
    spec(
        "nacl.signing.SigningKey.generate",
        "ecdsa-eddsa-dsa",
        "EdDSA",
        Param::Fixed("Ed25519"),
    ),
    spec(
        "nacl.signing.SigningKey",
        "ecdsa-eddsa-dsa",
        "EdDSA",
        Param::Fixed("Ed25519"),
    ),
    spec(
        "nacl.signing.VerifyKey",
        "ecdsa-eddsa-dsa",
        "EdDSA",
        Param::Fixed("Ed25519"),
    ),
    // Paramiko: the keys of SSH.
    spec(
        "paramiko.RSAKey.generate",
        "rsa",
        "RSA",
        Param::KeySize(Some(0), "bits"),
    ),
    spec(
        "paramiko.ECDSAKey.generate",
        "ecdsa-eddsa-dsa",
        "ECDSA",
        Param::None,
    ),
    spec(
        "paramiko.DSSKey.generate",
        "ecdsa-eddsa-dsa",
        "DSA",
        Param::None,
    ),
    spec(
        "Crypto.PublicKey.DSA.generate",
        "ecdsa-eddsa-dsa",
        "DSA",
        Param::KeySize(Some(0), "bits"),
    ),
    spec(
        "Crypto.PublicKey.ECC.generate",
        "ecdsa-eddsa-dsa",
        "ECDSA",
        Param::Curve(None, "curve"),
    ),
    spec("Crypto.Cipher.PKCS1_OAEP.new", "rsa", "RSA", Param::None),
    spec("Crypto.Cipher.PKCS1_v1_5.new", "rsa", "RSA", Param::None),
    spec("Crypto.Cipher.DES.new", "weak-cipher", "DES", Param::None),
    spec("Crypto.Cipher.DES3.new", "weak-cipher", "3DES", Param::None),
    spec("Crypto.Cipher.ARC4.new", "weak-cipher", "RC4", Param::None),
    spec("Crypto.Cipher.ARC2.new", "weak-cipher", "RC2", Param::None),
    spec(
        "Crypto.Cipher.Blowfish.new",
        "weak-cipher",
        "Blowfish",
        Param::None,
    ),
];

fn text<'a>(n: Node<'_>, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

/// `a.b.c` for an identifier or a chain of attributes; `None` otherwise
/// (calls, subscripts).
fn dotted(n: Node<'_>, src: &[u8]) -> Option<String> {
    match n.kind() {
        "identifier" => Some(text(n, src).to_string()),
        "attribute" => {
            let object = dotted(n.child_by_field_name("object")?, src)?;
            let attribute = text(n.child_by_field_name("attribute")?, src);
            Some(format!("{object}.{attribute}"))
        }
        _ => None,
    }
}

/// The module path of a dotted name whose first part an import bound.
fn qualify(name: &str, bound: &HashMap<String, String>) -> Option<String> {
    let (head, rest) = match name.split_once('.') {
        Some((h, r)) => (h, Some(r)),
        None => (name, None),
    };
    let base = bound.get(head)?;
    let full = match rest {
        Some(r) => format!("{base}.{r}"),
        None => base.clone(),
    };
    // pycryptodomex installs the same API as `Cryptodome`.
    Some(match full.strip_prefix("Cryptodome.") {
        Some(r) => format!("Crypto.{r}"),
        None => full,
    })
}

/// An argument by position or keyword. Positions are not counted past a
/// `*args` or `**kwargs`.
fn argument<'t>(args: Node<'t>, pos: Option<usize>, kw: &str, src: &[u8]) -> Option<Node<'t>> {
    let mut positional = 0;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        match child.kind() {
            "comment" => {}
            "keyword_argument" => {
                let name = child.child_by_field_name("name").map(|n| text(n, src));
                if !kw.is_empty() && name == Some(kw) {
                    return child.child_by_field_name("value");
                }
            }
            "list_splat" | "dictionary_splat" => positional = usize::MAX / 2,
            _ => {
                if Some(positional) == pos {
                    return Some(child);
                }
                positional += 1;
            }
        }
    }
    None
}

/// The value of a plain string literal (no interpolation, no concatenation).
fn string_value<'a>(n: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    if n.kind() != "string" {
        return None;
    }
    let mut cursor = n.walk();
    let mut value = "";
    for child in n.named_children(&mut cursor) {
        match child.kind() {
            "string_content" => value = text(child, src),
            "interpolation" => return None,
            _ => {}
        }
    }
    Some(value)
}

/// A decimal integer literal (`2048`, `4_096`).
fn integer_value(n: Node<'_>, src: &[u8]) -> Option<String> {
    if n.kind() != "integer" {
        return None;
    }
    let digits: String = text(n, src).chars().filter(|c| *c != '_').collect();
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// A curve: `ec.SECP256R1()` (cryptography) or `"P-256"` (pycryptodome).
fn curve_value(n: Node<'_>, src: &[u8]) -> Option<&'static str> {
    let name = match n.kind() {
        "call" => dotted(n.child_by_field_name("function")?, src)?,
        "string" => string_value(n, src)?.to_string(),
        _ => dotted(n, src)?,
    };
    curve(name.rsplit('.').next().unwrap_or(""))
}

/// The method a call is an argument of: `sign` for
/// `key.sign(data, padding.PSS(...))`, by position or keyword.
fn enclosing_method<'a>(call: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    let mut parent = call.parent()?;
    if parent.kind() == "keyword_argument" {
        parent = parent.parent()?;
    }
    if parent.kind() != "argument_list" {
        return None;
    }
    let outer = parent.parent().filter(|n| n.kind() == "call")?;
    let function = outer.child_by_field_name("function")?;
    if function.kind() != "attribute" {
        return None;
    }
    Some(text(function.child_by_field_name("attribute")?, src))
}

/// `hashes.SHA256()` as the catalog writes it: `SHA-256`.
fn sha_name(n: Node<'_>, src: &[u8]) -> Option<&'static str> {
    let function = dotted(n.child_by_field_name("function")?, src)?;
    sha(function.rsplit('.').next()?)
}

/// RSA padding from `cryptography`: OAEP is encryption, PSS a signature, and
/// PKCS #1 v1.5 either, told by the method it is passed to. The rule and the
/// parameter, as the algorithm catalog writes it (`OAEP with SHA-256`).
fn rsa_padding(
    kind: &str,
    call: Node<'_>,
    args: Node<'_>,
    src: &[u8],
) -> Option<(&'static str, String)> {
    let method = enclosing_method(call, src);
    Some(match kind {
        "OAEP" => {
            let hash = argument(args, None, "algorithm", src).and_then(|n| sha_name(n, src));
            (
                "rsa",
                hash.map_or("OAEP".into(), |h| format!("OAEP with {h}")),
            )
        }
        "PSS" => ("ecdsa-eddsa-dsa", "PSS".into()),
        "PKCS1v15" => match method? {
            "sign" | "verify" => ("ecdsa-eddsa-dsa", "PKCS #1 v1.5".into()),
            "encrypt" | "decrypt" => ("rsa", "PKCS #1 v1.5".into()),
            _ => return None,
        },
        _ => return None,
    })
}

/// Top-level modules [`SPECS`] maps (`Crypto` also covers `Cryptodome`).
const MODULES: [&str; 5] = ["cryptography", "Crypto", "hashlib", "nacl", "paramiko"];

impl Detector for Python {
    fn may_find(&self, text: &str) -> bool {
        MODULES.iter().any(|m| text.contains(m))
    }

    fn analyze(
        &self,
        rel: &str,
        text_all: &str,
        context: Context,
        matches: &Matches,
    ) -> Option<Analysis> {
        if text_all.len() > MAX_AST_BYTES {
            return None;
        }
        let mut parser = Parser::new();
        parser.set_language(&LANGUAGE).ok()?;
        let tree = parser.parse(text_all, None)?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let src = text_all.as_bytes();
        let cap = &*CAP;

        let mut bound: HashMap<String, String> = HashMap::new();
        let mut calls: Vec<(Node<'_>, Node<'_>, Node<'_>)> = Vec::new();
        let mut analysis = Analysis {
            literals: literal::roles(root, text_all, &literal::PYTHON, matches),
            ..Analysis::default()
        };
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(&QUERY, root, src);
        while let Some(m) = matches.next() {
            let get = |i: u32| m.captures.iter().find(|c| c.index == i).map(|c| c.node);
            if let Some(module) = get(cap.import_module) {
                let module = text(module, src).to_string();
                match get(cap.import_alias) {
                    Some(alias) => {
                        bound.insert(text(alias, src).to_string(), module);
                    }
                    None => {
                        // `import a.b` binds `a`.
                        let head = module.split('.').next().unwrap_or_default().to_string();
                        bound.insert(head.clone(), head);
                    }
                }
            } else if let (Some(module), Some(name)) = (get(cap.from_module), get(cap.from_name)) {
                let name = text(name, src);
                let local = get(cap.from_alias).map_or(name, |a| text(a, src));
                bound.insert(local.to_string(), format!("{}.{name}", text(module, src)));
            } else if let (Some(call), Some(function), Some(arguments)) = (
                get(cap.call),
                get(cap.call_function),
                get(cap.call_arguments),
            ) {
                calls.push((call, function, arguments));
            } else if let Some(n) = get(cap.noncode) {
                analysis.non_code.push(n.byte_range());
            }
        }

        let lines: Vec<&str> = text_all.lines().collect();
        for (call, function, args) in calls {
            let Some(name) = dotted(function, src).and_then(|d| qualify(&d, &bound)) else {
                continue;
            };
            let (line_no, span) = call_lines(call, function, args);
            let line = lines.get(line_no - 1).copied().unwrap_or("");
            let site = Site {
                rel,
                line_no,
                line,
                context,
            };
            let at = |rule: &str, algorithm: &str, parameter: Option<String>| {
                finding(rule, algorithm, parameter, &site)
            };
            if let Some(s) = SPECS.iter().find(|s| s.call == name) {
                let parameter = match s.param {
                    Param::None => None,
                    Param::Fixed(p) => Some(p.to_string()),
                    Param::KeySize(pos, kw) => argument(args, pos, kw, src)
                        .and_then(|n| integer_value(n, src))
                        .map(|bits| format!("{}-{bits}", s.algorithm)),
                    Param::Curve(pos, kw) => argument(args, pos, kw, src)
                        .and_then(|n| curve_value(n, src))
                        .map(str::to_string),
                };
                let mut f = at(s.rule, s.algorithm, parameter);
                if s.rule == "weak-hash" {
                    classify_hash_use(&mut f, args, line, src);
                }
                analysis.push(f, span.clone());
            } else if name == "hashlib.new"
                && let Some(alg) = argument(args, Some(0), "name", src)
                    .and_then(|n| string_value(n, src))
                    .and_then(weak_hash)
            {
                let mut f = at("weak-hash", alg, None);
                classify_hash_use(&mut f, args, line, src);
                analysis.push(f, span.clone());
            } else if let Some(kind) =
                name.strip_prefix("cryptography.hazmat.primitives.asymmetric.padding.")
                && let Some((rule, parameter)) = rsa_padding(kind, call, args, src)
            {
                analysis.push(at(rule, "RSA", Some(parameter)), span.clone());
            }
            // pycryptodome ciphers: ECB is a mode argument of `new`.
            if name.starts_with("Crypto.Cipher.")
                && name.ends_with(".new")
                && argument(args, Some(1), "mode", src)
                    .and_then(|n| dotted(n, src))
                    .is_some_and(|m| m.ends_with("MODE_ECB"))
            {
                analysis.push(at("ecb-mode", "ECB", None), span.clone());
            }
        }
        Some(analysis)
    }
}

/// A weak hash protects nothing when the call says `usedforsecurity=False`
/// or the line reads as a checksum: inventory at info severity, as the
/// pattern rule does.
fn classify_hash_use(f: &mut Finding, args: Node<'_>, line: &str, src: &[u8]) {
    let declared =
        argument(args, None, "usedforsecurity", src).is_some_and(|n| n.kind() == "false");
    let function = std::str::from_utf8(src)
        .ok()
        .and_then(|s| literal::function_name(args, s, &literal::PYTHON));
    hash_usage(f, declared, line, function);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Detection, Severity, Usage};
    use crate::{algorithms, catalog};

    fn analyze(src: &str) -> Analysis {
        Python
            .analyze("app.py", src, Context::Production, &Matches::default())
            .expect("parses")
    }

    fn found(src: &str) -> Vec<(String, usize, Option<String>, Option<String>)> {
        analyze(src)
            .findings
            .into_iter()
            .map(|f| {
                let (algorithm, parameter) =
                    f.asset.map_or((None, None), |a| (a.algorithm, a.parameter));
                (f.rule, f.line.unwrap(), algorithm, parameter)
            })
            .collect()
    }

    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn resolves_imports_and_reads_parameters() {
        let src = "\
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import hashlib
from Cryptodome.Cipher import AES, DES3 as TDES
import Crypto.PublicKey.RSA as PyRSA

k = rsa.generate_private_key(public_exponent=65537, key_size=3_072)
e = ec.generate_private_key(ec.SECP384R1())
x = X25519PrivateKey.generate()
h = hashlib.new('md5', data)
c = AES.new(key, AES.MODE_ECB)
t = TDES.new(key, TDES.MODE_CBC, iv)
r = PyRSA.generate(2048)
";
        assert_eq!(
            found(src),
            vec![
                ("rsa".into(), 7, some("RSA"), some("RSA-3072")),
                ("ecdsa-eddsa-dsa".into(), 8, some("ECDSA"), some("P-384")),
                ("ecdh-dh".into(), 9, some("X25519"), None),
                ("weak-hash".into(), 10, some("MD5"), None),
                ("ecb-mode".into(), 11, some("ECB"), None),
                ("weak-cipher".into(), 12, some("3DES"), None),
                ("rsa".into(), 13, some("RSA"), some("RSA-2048")),
            ]
        );
        let a = analyze(src);
        assert!(a.findings.iter().all(|f| f.confidence == Confidence::High));
        assert!(a.findings.iter().all(|f| f.detection == Detection::Ast));
    }

    #[test]
    fn rsa_padding_tells_encryption_from_signatures() {
        let src = "\
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
sig = key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
old = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
pt = key.decrypt(ct, padding=padding.PKCS1v15())
p = padding.PKCS1v15()
";
        assert_eq!(
            found(src),
            vec![
                ("rsa".into(), 3, some("RSA"), some("OAEP with SHA-256")),
                ("ecdsa-eddsa-dsa".into(), 4, some("RSA"), some("PSS")),
                (
                    "ecdsa-eddsa-dsa".into(),
                    5,
                    some("RSA"),
                    some("PKCS #1 v1.5")
                ),
                ("rsa".into(), 6, some("RSA"), some("PKCS #1 v1.5")),
            ]
        );
        let a = analyze(src);
        let primitives: Vec<_> = a
            .findings
            .iter()
            .map(|f| f.asset.as_ref().unwrap().primitive)
            .collect();
        use crate::model::Primitive::{KeyEstablishment, Signature};
        assert_eq!(
            primitives,
            [KeyEstablishment, Signature, Signature, KeyEstablishment]
        );
    }

    #[test]
    fn usedforsecurity_false_is_info() {
        let a =
            analyze("import hashlib\nd = hashlib.md5(body, usedforsecurity=False).hexdigest()\n");
        assert_eq!(a.findings.len(), 1);
        assert_eq!(a.findings[0].usage, Some(Usage::NonSecurity));
        assert_eq!(a.findings[0].severity, Severity::Info);
    }

    #[test]
    fn unresolved_names_are_not_findings() {
        // No import binds `rsa`, `hashlib` or `AES`: a local object, not the library.
        let src = "\
rsa = load_helper()
k = rsa.generate_private_key(key_size=2048)
h = hashlib.md5(data)
c = AES.new(key, AES.MODE_ECB)
";
        assert!(found(src).is_empty());
    }

    #[test]
    fn names_in_comments_strings_and_safe_calls_are_not_findings() {
        let src = "\
\"\"\"Uses md5 and RSA in the old version.\"\"\"
import hashlib
from Crypto.Cipher import AES
# h = hashlib.md5(data)
s = \"hashlib.md5(data)\"
h = hashlib.sha256(data)
c = AES.new(key, AES.MODE_GCM)
";
        assert!(found(src).is_empty());
        let a = analyze(src);
        assert_eq!(a.non_code.len(), 2, "docstring and comment");
    }

    #[test]
    fn boxes_signatures_and_ssh_keys() {
        let src = "\
import paramiko
from nacl.public import Box, PrivateKey
from nacl.signing import SigningKey

own = PrivateKey.generate()
box = Box(own, peer)
signer = SigningKey.generate()
host = paramiko.RSAKey.generate(3072)
";
        let rows: Vec<(String, usize, Option<String>)> = found(src)
            .into_iter()
            .map(|(rule, line, algorithm, _)| (rule, line, algorithm))
            .collect();
        assert_eq!(
            rows,
            [
                ("ecdh-dh".to_string(), 5, Some("X25519".to_string())),
                ("ecdh-dh".to_string(), 6, Some("X25519".to_string())),
                ("ecdsa-eddsa-dsa".to_string(), 7, Some("EdDSA".to_string())),
                ("rsa".to_string(), 8, Some("RSA".to_string())),
            ]
        );
        // The same names from another module are not these.
        assert!(
            found("from records import PrivateKey\n\nown = PrivateKey.generate()\n").is_empty()
        );
    }

    #[test]
    fn modules_cover_every_spec() {
        for s in SPECS {
            assert!(Python.may_find(s.call), "{}", s.call);
        }
        assert!(Python.may_find("from Cryptodome.Cipher import DES"));
        assert!(!Python.may_find("import os\nprint(os.getcwd())\n"));
    }

    #[test]
    fn every_spec_names_a_catalog_algorithm() {
        for s in SPECS {
            let primitive = catalog::expect(s.rule)
                .primitive
                .expect("rule has a primitive");
            assert!(
                algorithms::lookup(s.algorithm, primitive).is_some(),
                "{} -> {} ({:?})",
                s.call,
                s.algorithm,
                primitive
            );
        }
        for name in ["md5", "MD4", "sha-1", "SHA_1"] {
            let alg = weak_hash(name).expect("weak");
            let primitive = catalog::expect("weak-hash").primitive.unwrap();
            assert!(algorithms::lookup(alg, primitive).is_some(), "{alg}");
        }
        assert_eq!(weak_hash("sha256"), None);
    }

    #[test]
    fn files_that_do_not_parse_are_left_to_the_patterns() {
        let src = "import hashlib\ndef broken(:\n    return hashlib.md5(x)\n";
        assert!(
            Python
                .analyze("broken.py", src, Context::Production, &Matches::default())
                .is_none()
        );
    }
}
