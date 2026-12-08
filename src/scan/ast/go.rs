// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Go: the standard library's `crypto/*` packages and
//! `golang.org/x/crypto`, resolved through the file's imports (renamed
//! imports included). A call counts only when its package name was bound by
//! an import. Literal arguments give the parameters: key size, curve, the
//! OAEP hash and the ML-KEM parameter set.

use std::collections::HashMap;
use std::sync::LazyLock;

use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator};

use super::{
    Analysis, Detector, MAX_AST_BYTES, Matches, Site, call_lines, curve, finding, hash_usage,
    literal, sha,
};
use crate::model::Context;

/// The Go detector.
pub struct Go;

static LANGUAGE: LazyLock<Language> = LazyLock::new(|| tree_sitter_go::LANGUAGE.into());

static QUERY: LazyLock<Query> = LazyLock::new(|| {
    Query::new(&LANGUAGE, include_str!("../../../queries/go.scm")).expect("queries/go.scm compiles")
});

struct Captures {
    import_name: u32,
    import_path: u32,
    call: u32,
    call_function: u32,
    call_arguments: u32,
    noncode: u32,
}

static CAP: LazyLock<Captures> = LazyLock::new(|| {
    let i = |name: &str| {
        QUERY
            .capture_index_for_name(name)
            .unwrap_or_else(|| panic!("queries/go.scm has no @{name}"))
    };
    Captures {
        import_name: i("import.name"),
        import_path: i("import.path"),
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
    /// Always this parameter.
    Fixed(&'static str),
    /// An integer key size at this position.
    KeySize(usize),
    /// A curve at this position: `elliptic.P256()`.
    Curve(usize),
    /// The hash of OAEP at this position: `sha256.New()`.
    Oaep(usize),
}

/// A call that is a finding.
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

const SIG: &str = "ecdsa-eddsa-dsa";
const KEX: &str = "ecdh-dh";
const PKCS1: Param = Param::Fixed("PKCS #1 v1.5");
const PSS: Param = Param::Fixed("PSS");
const ED25519: Param = Param::Fixed("Ed25519");

static SPECS: &[Spec] = &[
    // crypto/rsa
    spec("crypto/rsa.GenerateKey", "rsa", "RSA", Param::KeySize(1)),
    spec(
        "crypto/rsa.GenerateMultiPrimeKey",
        "rsa",
        "RSA",
        Param::KeySize(2),
    ),
    spec("crypto/rsa.EncryptOAEP", "rsa", "RSA", Param::Oaep(0)),
    spec("crypto/rsa.DecryptOAEP", "rsa", "RSA", Param::Oaep(0)),
    spec("crypto/rsa.EncryptPKCS1v15", "rsa", "RSA", PKCS1),
    spec("crypto/rsa.DecryptPKCS1v15", "rsa", "RSA", PKCS1),
    spec("crypto/rsa.DecryptPKCS1v15SessionKey", "rsa", "RSA", PKCS1),
    spec("crypto/rsa.SignPKCS1v15", SIG, "RSA", PKCS1),
    spec("crypto/rsa.VerifyPKCS1v15", SIG, "RSA", PKCS1),
    spec("crypto/rsa.SignPSS", SIG, "RSA", PSS),
    spec("crypto/rsa.VerifyPSS", SIG, "RSA", PSS),
    // crypto/ecdsa, crypto/ed25519, crypto/dsa
    spec("crypto/ecdsa.GenerateKey", SIG, "ECDSA", Param::Curve(0)),
    spec("crypto/ecdsa.Sign", SIG, "ECDSA", Param::None),
    spec("crypto/ecdsa.SignASN1", SIG, "ECDSA", Param::None),
    spec("crypto/ecdsa.Verify", SIG, "ECDSA", Param::None),
    spec("crypto/ecdsa.VerifyASN1", SIG, "ECDSA", Param::None),
    spec("crypto/ed25519.GenerateKey", SIG, "EdDSA", ED25519),
    spec("crypto/ed25519.NewKeyFromSeed", SIG, "EdDSA", ED25519),
    spec("crypto/ed25519.Sign", SIG, "EdDSA", ED25519),
    spec("crypto/ed25519.Verify", SIG, "EdDSA", ED25519),
    spec(
        "golang.org/x/crypto/ed25519.GenerateKey",
        SIG,
        "EdDSA",
        ED25519,
    ),
    spec("golang.org/x/crypto/ed25519.Sign", SIG, "EdDSA", ED25519),
    spec("crypto/dsa.GenerateKey", SIG, "DSA", Param::None),
    spec("crypto/dsa.GenerateParameters", SIG, "DSA", Param::None),
    spec("crypto/dsa.Sign", SIG, "DSA", Param::None),
    spec("crypto/dsa.Verify", SIG, "DSA", Param::None),
    // Key agreement: crypto/ecdh, crypto/elliptic, x/crypto/curve25519
    spec("crypto/ecdh.P256", KEX, "ECDH", Param::Fixed("P-256")),
    spec("crypto/ecdh.P384", KEX, "ECDH", Param::Fixed("P-384")),
    spec("crypto/ecdh.P521", KEX, "ECDH", Param::Fixed("P-521")),
    spec("crypto/ecdh.X25519", KEX, "X25519", Param::None),
    spec("crypto/elliptic.GenerateKey", KEX, "ECDH", Param::Curve(0)),
    spec(
        "golang.org/x/crypto/curve25519.X25519",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/curve25519.ScalarMult",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/curve25519.ScalarBaseMult",
        KEX,
        "X25519",
        Param::None,
    ),
    // The boxes and the signatures of NaCl: X25519 and Ed25519.
    spec(
        "golang.org/x/crypto/nacl/box.GenerateKey",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/nacl/box.Precompute",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/nacl/box.Seal",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/nacl/box.Open",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/nacl/box.SealAnonymous",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/nacl/box.OpenAnonymous",
        KEX,
        "X25519",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/nacl/sign.GenerateKey",
        SIG,
        "EdDSA",
        ED25519,
    ),
    spec("golang.org/x/crypto/nacl/sign.Sign", SIG, "EdDSA", ED25519),
    spec("golang.org/x/crypto/nacl/sign.Open", SIG, "EdDSA", ED25519),
    // Hashes and ciphers
    spec("crypto/md5.New", "weak-hash", "MD5", Param::None),
    spec("crypto/md5.Sum", "weak-hash", "MD5", Param::None),
    spec("crypto/sha1.New", "weak-hash", "SHA-1", Param::None),
    spec("crypto/sha1.Sum", "weak-hash", "SHA-1", Param::None),
    spec(
        "golang.org/x/crypto/md4.New",
        "weak-hash",
        "MD4",
        Param::None,
    ),
    spec("crypto/des.NewCipher", "weak-cipher", "DES", Param::None),
    spec(
        "crypto/des.NewTripleDESCipher",
        "weak-cipher",
        "3DES",
        Param::None,
    ),
    spec("crypto/rc4.NewCipher", "weak-cipher", "RC4", Param::None),
    spec(
        "golang.org/x/crypto/blowfish.NewCipher",
        "weak-cipher",
        "Blowfish",
        Param::None,
    ),
    spec(
        "golang.org/x/crypto/blowfish.NewSaltedCipher",
        "weak-cipher",
        "Blowfish",
        Param::None,
    ),
    // Post-quantum: crypto/mlkem
    spec(
        "crypto/mlkem.GenerateKey768",
        "pqc-adoption",
        "ML-KEM-768",
        Param::None,
    ),
    spec(
        "crypto/mlkem.NewDecapsulationKey768",
        "pqc-adoption",
        "ML-KEM-768",
        Param::None,
    ),
    spec(
        "crypto/mlkem.NewEncapsulationKey768",
        "pqc-adoption",
        "ML-KEM-768",
        Param::None,
    ),
    spec(
        "crypto/mlkem.GenerateKey1024",
        "pqc-adoption",
        "ML-KEM-1024",
        Param::None,
    ),
    spec(
        "crypto/mlkem.NewDecapsulationKey1024",
        "pqc-adoption",
        "ML-KEM-1024",
        Param::None,
    ),
    spec(
        "crypto/mlkem.NewEncapsulationKey1024",
        "pqc-adoption",
        "ML-KEM-1024",
        Param::None,
    ),
];

fn text<'a>(n: Node<'_>, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

/// `a.b.c` for an identifier or a chain of selectors; `None` otherwise.
fn dotted(n: Node<'_>, src: &[u8]) -> Option<String> {
    match n.kind() {
        "identifier" | "package_identifier" => Some(text(n, src).to_string()),
        "selector_expression" => {
            let operand = dotted(n.child_by_field_name("operand")?, src)?;
            let field = text(n.child_by_field_name("field")?, src);
            Some(format!("{operand}.{field}"))
        }
        _ => None,
    }
}

/// The import path of a dotted name whose first part an import bound.
fn qualify(name: &str, bound: &HashMap<String, String>) -> Option<String> {
    let (head, rest) = name.split_once('.')?;
    Some(format!("{}.{rest}", bound.get(head)?))
}

/// The argument at `index`.
fn arg(args: Node<'_>, index: usize) -> Option<Node<'_>> {
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .nth(index)
}

/// A decimal integer literal (`2048`, `4_096`).
fn integer_value(n: Node<'_>, src: &[u8]) -> Option<String> {
    if n.kind() != "int_literal" {
        return None;
    }
    let digits: String = text(n, src).chars().filter(|c| *c != '_').collect();
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// The resolved name of a call argument: `crypto/elliptic.P256` for
/// `elliptic.P256()`.
fn called(n: Node<'_>, src: &[u8], bound: &HashMap<String, String>) -> Option<String> {
    if n.kind() != "call_expression" {
        return None;
    }
    qualify(&dotted(n.child_by_field_name("function")?, src)?, bound)
}

/// The hash a `New` function builds: `crypto/sha256.New` is `SHA-256`.
fn hash_of(function: &str) -> Option<&'static str> {
    let (path, name) = function.rsplit_once('.')?;
    let package = path.rsplit('/').next()?;
    match (package, name) {
        ("sha512", "New384") => Some("SHA-384"),
        ("sha256", "New224") => Some("SHA-224"),
        (p, "New") => sha(p),
        _ => None,
    }
}

impl Detector for Go {
    fn may_find(&self, text: &str) -> bool {
        text.contains("crypto/")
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
            literals: literal::roles(root, text_all, &literal::GO, matches),
            ..Analysis::default()
        };
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(&QUERY, root, src);
        while let Some(m) = matches.next() {
            let get = |i: u32| m.captures.iter().find(|c| c.index == i).map(|c| c.node);
            if let Some(path) = get(cap.import_path) {
                let path = text(path, src);
                let local = match get(cap.import_name) {
                    // `import . "p"` and `import _ "p"` bind no name.
                    Some(n) if n.kind() != "package_identifier" => continue,
                    Some(n) => text(n, src),
                    None => path.rsplit('/').next().unwrap_or(path),
                };
                bound.insert(local.to_string(), path.to_string());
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
            let Some(s) = SPECS.iter().find(|s| s.call == name) else {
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
            let parameter = match s.param {
                Param::None => None,
                Param::Fixed(p) => Some(p.to_string()),
                Param::KeySize(i) => arg(args, i)
                    .and_then(|n| integer_value(n, src))
                    .map(|bits| format!("{}-{bits}", s.algorithm)),
                Param::Curve(i) => arg(args, i)
                    .and_then(|n| called(n, src, &bound))
                    .and_then(|f| curve(f.rsplit('.').next().unwrap_or("")))
                    .map(str::to_string),
                Param::Oaep(i) => {
                    let hash = arg(args, i)
                        .and_then(|n| called(n, src, &bound))
                        .and_then(|f| hash_of(&f));
                    Some(hash.map_or("OAEP".into(), |h| format!("OAEP with {h}")))
                }
            };
            let mut f = finding(s.rule, s.algorithm, parameter, &site);
            if s.rule == "weak-hash" {
                let function = literal::function_name(args, text_all, &literal::GO);
                hash_usage(&mut f, false, line, function);
            }
            analysis.push(f, span);
        }
        Some(analysis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Detection, Severity, Usage};
    use crate::{algorithms, catalog};

    fn analyze(src: &str) -> Analysis {
        Go.analyze("main.go", src, Context::Production, &Matches::default())
            .expect("parses")
    }

    type Row = (String, usize, Option<String>, Option<String>);

    fn rows(a: &Analysis) -> Vec<Row> {
        a.findings
            .iter()
            .map(|f| {
                let (algorithm, parameter) = f
                    .asset
                    .as_ref()
                    .map_or((None, None), |a| (a.algorithm.clone(), a.parameter.clone()));
                (f.rule.clone(), f.line.unwrap(), algorithm, parameter)
            })
            .collect()
    }

    fn row(rule: &str, line: usize, algorithm: &str, parameter: Option<&str>) -> Row {
        (
            rule.into(),
            line,
            Some(algorithm.into()),
            parameter.map(str::to_string),
        )
    }

    #[test]
    fn standard_library_through_imports() {
        let src = r#"package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/sha256"
	"golang.org/x/crypto/blowfish"
)

func main() {
	k, _ := stdrsa.GenerateKey(rand.Reader, 3_072)
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ct, _ := stdrsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, msg, nil)
	sig, _ := stdrsa.SignPKCS1v15(rand.Reader, k, 0, digest)
	sum := md5.Sum(data)
	c, _ := blowfish.NewCipher(key)
	dk, _ := mlkem.GenerateKey768()
	_, _, _, _, _, _, _, _ = e, x, ct, sig, sum, c, dk, k
}
"#;
        let a = analyze(src);
        assert_eq!(
            rows(&a),
            vec![
                row("rsa", 16, "RSA", Some("RSA-3072")),
                row("ecdsa-eddsa-dsa", 17, "ECDSA", Some("P-384")),
                row("ecdh-dh", 18, "X25519", None),
                row("rsa", 19, "RSA", Some("OAEP with SHA-256")),
                row("ecdsa-eddsa-dsa", 20, "RSA", Some("PKCS #1 v1.5")),
                row("weak-hash", 21, "MD5", None),
                row("weak-cipher", 22, "Blowfish", None),
                row("pqc-adoption", 23, "ML-KEM", Some("ML-KEM-768")),
            ]
        );
        assert!(a.findings.iter().all(|f| f.confidence == Confidence::High));
        assert!(a.findings.iter().all(|f| f.detection == Detection::Ast));
    }

    #[test]
    fn boxes_and_signatures_of_nacl() {
        let src = "package p\n\nimport (\n\t\"crypto/rand\"\n\n\t\"golang.org/x/crypto/nacl/box\"\n\t\"golang.org/x/crypto/nacl/secretbox\"\n\t\"golang.org/x/crypto/nacl/sign\"\n)\n\nfunc pairs(out, message []byte, nonce *[24]byte, key *[32]byte) {\n\tbox.GenerateKey(rand.Reader)\n\tsign.GenerateKey(rand.Reader)\n\tsecretbox.Seal(out, message, nonce, key)\n}\n";
        let found: Vec<(String, usize, Option<String>)> = rows(&analyze(src))
            .into_iter()
            .map(|(rule, line, algorithm, _)| (rule, line, algorithm))
            .collect();
        assert_eq!(
            found,
            [
                ("ecdh-dh".to_string(), 12, Some("X25519".to_string())),
                ("ecdsa-eddsa-dsa".to_string(), 13, Some("EdDSA".to_string())),
            ]
        );
    }

    #[test]
    fn checksums_are_info() {
        let src = "package p\n\nimport \"crypto/md5\"\n\nfunc etag(b []byte) [16]byte { return md5.Sum(b) }\n";
        let a = analyze(src);
        assert_eq!(a.findings[0].usage, Some(Usage::NonSecurity));
        assert_eq!(a.findings[0].severity, Severity::Info);
    }

    #[test]
    fn unresolved_comments_and_safe_calls_are_not_findings() {
        let src = r#"package p

import (
	"crypto/sha256"
	_ "crypto/sha1"
	"example.com/legacy/rsa"
)

// md5.Sum(data) and rsa.GenerateKey were used before.
func f() {
	_ = sha256.Sum256(data)
	_, _ = rsa.GenerateKey(nil, 2048)
	_ = des.NewCipher(key)
}
"#;
        let a = analyze(src);
        assert!(rows(&a).is_empty(), "{:?}", rows(&a));
        assert_eq!(a.non_code.len(), 1);
    }

    #[test]
    fn files_that_do_not_parse_are_left_to_the_patterns() {
        let src = "package p\nimport \"crypto/md5\"\nfunc f( {\n";
        assert!(
            Go.analyze("broken.go", src, Context::Production, &Matches::default())
                .is_none()
        );
    }

    #[test]
    fn every_spec_names_a_catalog_algorithm() {
        for s in SPECS {
            let found = match catalog::expect(s.rule).primitive {
                Some(p) => algorithms::lookup(s.algorithm, p),
                None => algorithms::lookup_any(s.algorithm),
            };
            assert!(found.is_some(), "{} -> {}", s.call, s.algorithm);
            assert!(Go.may_find(s.call), "{}", s.call);
        }
        assert_eq!(hash_of("crypto/sha512.New384"), Some("SHA-384"));
        assert_eq!(hash_of("crypto/sha1.New"), Some("SHA-1"));
        assert_eq!(hash_of("crypto/md5.New"), None);
    }
}
