// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! JavaScript and TypeScript: `node:crypto`, WebCrypto (`crypto.subtle`),
//! `jsonwebtoken` and `jose`. Names are resolved through `import`,
//! `require` (destructuring included) and aliases such as
//! `const subtle = window.crypto.subtle`. A call counts only when its first
//! name was bound that way, or is the WebCrypto global that no local name
//! shadows. Literal arguments give the parameters: key type and size, curve,
//! cipher name, hash name, RSA padding and the JOSE `alg`.

use std::collections::HashMap;
use std::sync::LazyLock;

use tree_sitter::{Language, Node, Parser, Query, QueryCursor, StreamingIterator};

use super::{
    Analysis, Detector, MAX_AST_BYTES, Matches, Site, call_lines, curve, finding, hash_usage,
    literal, sha, weak_hash,
};
use crate::algorithms;
use crate::model::{Context, Primitive, QuantumStatus};

const QUERY_JS: &str = include_str!("../../../queries/javascript.scm");
const QUERY_TS: &str = include_str!("../../../queries/typescript.scm");

struct Captures {
    import_default: u32,
    import_namespace: u32,
    import_name: u32,
    import_alias: u32,
    import_source: u32,
    require_name: u32,
    require_pattern: u32,
    require_source: u32,
    alias_name: u32,
    alias_value: u32,
    local_name: u32,
    call: u32,
    call_function: u32,
    call_arguments: u32,
    noncode: u32,
}

struct Grammar {
    language: Language,
    query: Query,
    cap: Captures,
}

impl Grammar {
    fn new(language: Language, source: &str, file: &str) -> Grammar {
        let query =
            Query::new(&language, source).unwrap_or_else(|e| panic!("{file} compiles: {e}"));
        let i = |name: &str| {
            query
                .capture_index_for_name(name)
                .unwrap_or_else(|| panic!("{file} has no @{name}"))
        };
        let cap = Captures {
            import_default: i("import.default"),
            import_namespace: i("import.namespace"),
            import_name: i("import.name"),
            import_alias: i("import.alias"),
            import_source: i("import.source"),
            require_name: i("require.name"),
            require_pattern: i("require.pattern"),
            require_source: i("require.source"),
            alias_name: i("alias.name"),
            alias_value: i("alias.value"),
            local_name: i("local.name"),
            call: i("call"),
            call_function: i("call.function"),
            call_arguments: i("call.arguments"),
            noncode: i("noncode"),
        };
        Grammar {
            language,
            query,
            cap,
        }
    }
}

static JS_GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    Grammar::new(
        tree_sitter_javascript::LANGUAGE.into(),
        QUERY_JS,
        "queries/javascript.scm",
    )
});

static TS_GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    Grammar::new(
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        &format!("{QUERY_JS}\n{QUERY_TS}"),
        "queries/typescript.scm",
    )
});

static TSX_GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    Grammar::new(
        tree_sitter_typescript::LANGUAGE_TSX.into(),
        &format!("{QUERY_JS}\n{QUERY_TS}"),
        "queries/typescript.scm",
    )
});

/// A JavaScript or TypeScript detector, by grammar.
pub struct Script(&'static LazyLock<Grammar>);

/// `.js`, `.mjs`, `.cjs` and `.jsx`.
pub static JAVASCRIPT: Script = Script(&JS_GRAMMAR);
/// `.ts`, `.mts` and `.cts`.
pub static TYPESCRIPT: Script = Script(&TS_GRAMMAR);
/// `.tsx`.
pub static TSX: Script = Script(&TSX_GRAMMAR);

/// Modules this detector maps (`node:crypto` is `crypto`).
const MODULES: [&str; 3] = ["crypto", "jsonwebtoken", "jose"];

fn text<'a>(n: Node<'_>, src: &'a [u8]) -> &'a str {
    n.utf8_text(src).unwrap_or("")
}

/// `node:crypto` and `crypto` are the same module.
fn module(source: &str) -> &str {
    source.strip_prefix("node:").unwrap_or(source)
}

/// `a.b.c` for an identifier or a chain of properties; `require('m').b` is
/// `require:m.b`. `None` for anything else.
fn dotted(n: Node<'_>, src: &[u8]) -> Option<String> {
    match n.kind() {
        "identifier" => Some(text(n, src).to_string()),
        "member_expression" => {
            let object = dotted(n.child_by_field_name("object")?, src)?;
            let property = text(n.child_by_field_name("property")?, src);
            Some(format!("{object}.{property}"))
        }
        "call_expression" => {
            let function = n.child_by_field_name("function")?;
            if function.kind() != "identifier" || text(function, src) != "require" {
                return None;
            }
            let source =
                arg(n.child_by_field_name("arguments")?, 0).and_then(|a| string_value(a, src))?;
            Some(format!("require:{}", module(source)))
        }
        // `(0, crypto_1.createHash)(...)`: compiler output calls through a
        // sequence whose last expression is the function.
        "parenthesized_expression" | "sequence_expression" => {
            let last = u32::try_from(n.named_child_count().checked_sub(1)?).ok()?;
            dotted(n.named_child(last)?, src)
        }
        _ => None,
    }
}

/// The module path of a dotted name. Its first part must be bound by an
/// import, a `require` or an alias, or be the WebCrypto global (`crypto`,
/// `window.crypto`, `self.crypto`, `globalThis.crypto`) with no local name
/// shadowing it. Every way to reach WebCrypto becomes `webcrypto.subtle.*`.
fn qualify(name: &str, bound: &HashMap<String, String>) -> Option<String> {
    let (head, rest) = match name.split_once('.') {
        Some((h, r)) => (h, Some(r)),
        None => (name, None),
    };
    let base = if let Some(m) = head.strip_prefix("require:") {
        m.to_string()
    } else if let Some(b) = bound.get(head) {
        if b.is_empty() {
            // A local name: not the library, not the global.
            return None;
        }
        b.clone()
    } else {
        match head {
            "window" | "self" | "globalThis" | "global" => "global".to_string(),
            "crypto" => "global.crypto".to_string(),
            _ => return None,
        }
    };
    // `import_crypto.default.createHash`: the default export of a compiled
    // import is the module itself.
    let rest = rest.map(|r| r.strip_prefix("default.").unwrap_or(r));
    let full = match rest {
        Some(r) => format!("{base}.{r}"),
        None => base,
    };
    for prefix in [
        "global.crypto.subtle.",
        "global.crypto.webcrypto.subtle.",
        "crypto.webcrypto.subtle.",
        "crypto.subtle.",
    ] {
        if let Some(method) = full.strip_prefix(prefix) {
            return Some(format!("webcrypto.subtle.{method}"));
        }
    }
    Some(full)
}

/// The identifier a chain of calls and properties starts from:
/// `jose` in `new jose.SignJWT(c).setProtectedHeader(h)`.
fn chain_root(mut n: Node<'_>) -> Option<Node<'_>> {
    loop {
        n = match n.kind() {
            "identifier" => return Some(n),
            "member_expression" => n.child_by_field_name("object")?,
            "call_expression" => n.child_by_field_name("function")?,
            "new_expression" => n.child_by_field_name("constructor")?,
            "parenthesized_expression" | "await_expression" => n.named_child(0)?,
            _ => return None,
        };
    }
}

/// The argument at `index`. Positions are not counted past a spread.
fn arg(args: Node<'_>, index: usize) -> Option<Node<'_>> {
    let mut cursor = args.walk();
    let mut position = 0;
    for child in args.named_children(&mut cursor) {
        match child.kind() {
            "comment" => {}
            "spread_element" => return None,
            _ if position == index => return Some(child),
            _ => position += 1,
        }
    }
    None
}

/// The value of a string literal, or of a template without substitutions.
fn string_value<'a>(n: Node<'_>, src: &'a [u8]) -> Option<&'a str> {
    match n.kind() {
        "string" => {
            let mut cursor = n.walk();
            let mut value = "";
            for child in n.named_children(&mut cursor) {
                match child.kind() {
                    "string_fragment" if value.is_empty() => value = text(child, src),
                    // Escapes or a second fragment: not a plain literal.
                    _ => return None,
                }
            }
            Some(value)
        }
        "template_string" => {
            let t = text(n, src);
            let inner = t.strip_prefix('`')?.strip_suffix('`')?;
            (!inner.contains("${") && !inner.contains('\\')).then_some(inner)
        }
        _ => None,
    }
}

/// A decimal integer literal (`2048`, `4_096`).
fn number_value(n: Node<'_>, src: &[u8]) -> Option<String> {
    if n.kind() != "number" {
        return None;
    }
    let digits: String = text(n, src).chars().filter(|c| *c != '_').collect();
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// The value of property `key` in an object literal.
fn property<'t>(obj: Node<'t>, key: &str, src: &[u8]) -> Option<Node<'t>> {
    if obj.kind() != "object" {
        return None;
    }
    let mut cursor = obj.walk();
    for pair in obj.named_children(&mut cursor) {
        if pair.kind() != "pair" {
            continue;
        }
        let Some(k) = pair.child_by_field_name("key") else {
            continue;
        };
        let name = match k.kind() {
            "property_identifier" => Some(text(k, src)),
            "string" => string_value(k, src),
            _ => None,
        };
        if name == Some(key) {
            return pair.child_by_field_name("value");
        }
    }
    None
}

/// The string value of property `key`.
fn property_str<'a>(obj: Option<Node<'_>>, key: &str, src: &'a [u8]) -> Option<&'a str> {
    property(obj?, key, src).and_then(|n| string_value(n, src))
}

/// What a resolved call is: rule, catalog algorithm and parameter.
type Asset = (&'static str, String, Option<String>);

fn asset(rule: &'static str, algorithm: &str, parameter: Option<String>) -> Asset {
    (rule, algorithm.to_string(), parameter)
}

/// A post-quantum or hybrid algorithm by name (`ml-kem-768`), for
/// `pqc-adoption`.
fn post_quantum(name: &str) -> Option<Asset> {
    let r = algorithms::lookup_any(name)?;
    matches!(
        r.algorithm.quantum,
        Some(QuantumStatus::Safe | QuantumStatus::Hybrid)
    )
    .then(|| asset("pqc-adoption", name, None))
}

/// A JOSE `alg` (`RS256`, `ES384`, `EdDSA`, `RSA-OAEP-256`): the rule its
/// catalog entry belongs to. Symmetric algorithms (`HS256`) are not in scope.
fn jose(alg: &str) -> Option<Asset> {
    let (r, rule) = if let Some(r) = algorithms::lookup(alg, Primitive::Signature) {
        (r, "ecdsa-eddsa-dsa")
    } else {
        let r = algorithms::lookup(alg, Primitive::KeyEstablishment)?;
        let rule = if r.algorithm.name == "RSA" {
            "rsa"
        } else {
            "ecdh-dh"
        };
        (r, rule)
    };
    match r.algorithm.quantum {
        Some(QuantumStatus::Vulnerable) => Some(asset(rule, alg, None)),
        Some(QuantumStatus::Safe | QuantumStatus::Hybrid) => Some(asset("pqc-adoption", alg, None)),
        _ => None,
    }
}

/// `generateKeyPair(type, options)` of `node:crypto`.
fn key_pair(kind: &str, options: Option<Node<'_>>, src: &[u8]) -> Option<Asset> {
    let size = |key: &str, alg: &str| {
        property(options?, key, src)
            .and_then(|n| number_value(n, src))
            .map(|bits| format!("{alg}-{bits}"))
    };
    let named_curve = || property_str(options, "namedCurve", src).and_then(curve);
    Some(match kind.to_ascii_lowercase().as_str() {
        "rsa" => asset("rsa", "RSA", size("modulusLength", "RSA")),
        "rsa-pss" => asset(
            "ecdsa-eddsa-dsa",
            "RSA",
            size("modulusLength", "RSA").or(Some("PSS".into())),
        ),
        "dsa" => asset("ecdsa-eddsa-dsa", "DSA", size("modulusLength", "DSA")),
        "ec" => asset(
            "ecdsa-eddsa-dsa",
            "ECDSA",
            named_curve().map(str::to_string),
        ),
        "ed25519" => asset("ecdsa-eddsa-dsa", "EdDSA", Some("Ed25519".into())),
        "ed448" => asset("ecdsa-eddsa-dsa", "EdDSA", Some("Ed448".into())),
        "x25519" => asset("ecdh-dh", "X25519", None),
        "x448" => asset("ecdh-dh", "X448", None),
        "dh" => asset("ecdh-dh", "DH", size("primeLength", "DH")),
        _ => return post_quantum(kind),
    })
}

/// An OpenSSL cipher name (`des-ede3-cbc`, `aes-128-ecb`): the weak cipher
/// it names, and whether its mode is ECB.
fn cipher(name: &str) -> (Option<&'static str>, bool) {
    let n = name.to_ascii_lowercase();
    let weak = if n.starts_with("des-ede") || n.starts_with("des3") {
        Some("3DES")
    } else if n.starts_with("des") {
        Some("DES")
    } else if n.starts_with("rc4") {
        Some("RC4")
    } else if n.starts_with("rc2") {
        Some("RC2")
    } else if n == "bf" || n.starts_with("bf-") || n.starts_with("blowfish") {
        Some("Blowfish")
    } else {
        None
    };
    (weak, n.ends_with("-ecb"))
}

/// `OAEP`, or `OAEP with SHA-256` when the hash is known.
fn oaep(hash: Option<&str>) -> String {
    hash.map_or("OAEP".into(), |h| format!("OAEP with {h}"))
}

/// The padding of `publicEncrypt({ key, padding, oaepHash }, data)`.
fn node_padding(options: Node<'_>, src: &[u8]) -> Option<String> {
    let padding = property(options, "padding", src).and_then(|p| dotted(p, src));
    let hash = property_str(Some(options), "oaepHash", src).and_then(sha);
    match padding
        .as_deref()
        .map(|p| p.rsplit('.').next().unwrap_or(p))
    {
        Some("RSA_PKCS1_PADDING") => Some("PKCS #1 v1.5".into()),
        Some("RSA_PKCS1_OAEP_PADDING") => Some(oaep(hash)),
        // oaepHash only applies to OAEP, the default padding.
        None if hash.is_some() => Some(oaep(hash)),
        _ => None,
    }
}

/// A WebCrypto call: `crypto.subtle.<method>(algorithm, ...)`.
fn webcrypto(method: &str, args: Node<'_>, src: &[u8]) -> Option<Asset> {
    let index = match method {
        "generateKey" | "sign" | "verify" | "encrypt" | "decrypt" | "deriveKey" | "deriveBits"
        | "digest" => 0,
        "importKey" => 2,
        "wrapKey" | "unwrapKey" => 3,
        _ => return None,
    };
    let alg = arg(args, index)?;
    let (name, params) = match alg.kind() {
        "object" => (property_str(Some(alg), "name", src)?, Some(alg)),
        _ => (string_value(alg, src)?, None),
    };
    let hash = params
        .and_then(|p| property(p, "hash", src))
        .and_then(|h| match h.kind() {
            "object" => property_str(Some(h), "name", src),
            _ => string_value(h, src),
        })
        .and_then(sha);
    let size = params
        .and_then(|p| property(p, "modulusLength", src))
        .and_then(|n| number_value(n, src))
        .map(|bits| format!("RSA-{bits}"));
    let named_curve = property_str(params, "namedCurve", src)
        .and_then(curve)
        .map(str::to_string);
    let signature = "ecdsa-eddsa-dsa";
    Some(match name.to_ascii_uppercase().as_str() {
        "RSA-OAEP" => asset("rsa", "RSA", size.or(Some(oaep(hash)))),
        "RSASSA-PKCS1-V1_5" => asset(signature, "RSA", size.or(Some("PKCS #1 v1.5".into()))),
        "RSA-PSS" => asset(signature, "RSA", size.or(Some("PSS".into()))),
        "ECDSA" => asset(signature, "ECDSA", named_curve),
        "ECDH" => asset("ecdh-dh", "ECDH", named_curve),
        "ED25519" => asset(signature, "EdDSA", Some("Ed25519".into())),
        "ED448" => asset(signature, "EdDSA", Some("Ed448".into())),
        "X25519" => asset("ecdh-dh", "X25519", None),
        "X448" => asset("ecdh-dh", "X448", None),
        "SHA-1" if method == "digest" => asset("weak-hash", "SHA-1", None),
        _ => return post_quantum(name),
    })
}

/// What a resolved call is, if it is one this detector maps.
fn classify(name: &str, args: Node<'_>, src: &[u8]) -> Vec<Asset> {
    let s = |i: usize| arg(args, i).and_then(|n| string_value(n, src));
    let mut out = Vec::new();
    match name {
        "crypto.createHash" | "crypto.hash" => {
            if let Some(h) = s(0).and_then(weak_hash) {
                out.push(asset("weak-hash", h, None));
            }
        }
        "crypto.createCipheriv"
        | "crypto.createDecipheriv"
        | "crypto.createCipher"
        | "crypto.createDecipher" => {
            if let Some(c) = s(0) {
                let (weak, ecb) = cipher(c);
                if let Some(w) = weak {
                    out.push(asset("weak-cipher", w, None));
                }
                if ecb {
                    out.push(asset("ecb-mode", "ECB", None));
                }
            }
        }
        "crypto.generateKeyPair" | "crypto.generateKeyPairSync" => {
            out.extend(s(0).and_then(|k| key_pair(k, arg(args, 1), src)));
        }
        "crypto.createECDH" => {
            let c = s(0).and_then(curve).map(str::to_string);
            out.push(asset("ecdh-dh", "ECDH", c));
        }
        "crypto.createDiffieHellman" => {
            let size = arg(args, 0)
                .and_then(|n| number_value(n, src))
                .map(|bits| format!("DH-{bits}"));
            out.push(asset("ecdh-dh", "DH", size));
        }
        "crypto.createDiffieHellmanGroup" | "crypto.getDiffieHellman" => {
            out.push(asset("ecdh-dh", "DH", None));
        }
        "crypto.publicEncrypt" | "crypto.privateDecrypt" => {
            let padding = arg(args, 0).and_then(|o| node_padding(o, src));
            out.push(asset("rsa", "RSA", padding));
        }
        "jsonwebtoken.sign" => {
            out.extend(property_str(arg(args, 2), "algorithm", src).and_then(jose));
        }
        "jsonwebtoken.verify" => {
            if let Some(list) = arg(args, 2).and_then(|o| property(o, "algorithms", src)) {
                let mut cursor = list.walk();
                let first = list
                    .named_children(&mut cursor)
                    .filter_map(|n| string_value(n, src))
                    .find_map(jose);
                out.extend(first);
            }
        }
        "jose.generateKeyPair" => out.extend(s(0).and_then(jose)),
        "jose.importPKCS8" | "jose.importSPKI" | "jose.importX509" | "jose.importJWK" => {
            out.extend(s(1).and_then(jose));
        }
        _ => {
            if let Some(method) = name.strip_prefix("webcrypto.subtle.") {
                out.extend(webcrypto(method, args, src));
            }
        }
    }
    out
}

impl Detector for Script {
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
        let g = &**self.0;
        let mut parser = Parser::new();
        parser.set_language(&g.language).ok()?;
        let tree = parser.parse(text_all, None)?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let src = text_all.as_bytes();
        let cap = &g.cap;

        let mut bound: HashMap<String, String> = HashMap::new();
        let mut aliases: Vec<(Node<'_>, Node<'_>)> = Vec::new();
        let mut locals: Vec<&str> = Vec::new();
        let mut calls: Vec<(Node<'_>, Node<'_>, Node<'_>)> = Vec::new();
        let mut analysis = Analysis {
            literals: literal::roles(root, text_all, &literal::JAVASCRIPT, matches),
            ..Analysis::default()
        };
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(&g.query, root, src);
        while let Some(m) = matches.next() {
            let get = |i: u32| m.captures.iter().find(|c| c.index == i).map(|c| c.node);
            if let Some(source) = get(cap.import_source) {
                let module = module(text(source, src));
                if let Some(n) = get(cap.import_default).or(get(cap.import_namespace)) {
                    bound.insert(text(n, src).to_string(), module.to_string());
                } else if let Some(n) = get(cap.import_name) {
                    let name = string_value(n, src).unwrap_or(text(n, src));
                    let local = get(cap.import_alias).map_or(name, |a| text(a, src));
                    let path = if name == "default" {
                        module.to_string()
                    } else {
                        format!("{module}.{name}")
                    };
                    bound.insert(local.to_string(), path);
                }
            } else if let Some(source) = get(cap.require_source) {
                let module = module(text(source, src));
                if let Some(n) = get(cap.require_name) {
                    bound.insert(text(n, src).to_string(), module.to_string());
                } else if let Some(pattern) = get(cap.require_pattern) {
                    bind_pattern(pattern, module, src, &mut bound);
                }
            } else if let (Some(name), Some(value)) = (get(cap.alias_name), get(cap.alias_value)) {
                aliases.push((name, value));
            } else if let Some(n) = get(cap.local_name) {
                locals.push(text(n, src));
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
        // Aliases in document order, so one can build on another.
        aliases.sort_by_key(|(n, _)| n.start_byte());
        for (name, value) in aliases {
            let resolved = dotted(value, src).and_then(|d| qualify(&d, &bound));
            bound.insert(text(name, src).to_string(), resolved.unwrap_or_default());
        }
        // Any other local name shadows the global of the same name.
        for name in locals {
            bound.entry(name.to_string()).or_default();
        }

        let lines: Vec<&str> = text_all.lines().collect();
        for (call, function, args) in calls {
            let (line_no, span) = call_lines(call, function, args);
            let line = lines.get(line_no - 1).copied().unwrap_or("");
            let site = Site {
                rel,
                line_no,
                line,
                context,
            };
            let mut assets = match dotted(function, src).and_then(|d| qualify(&d, &bound)) {
                Some(name) => classify(&name, args, src),
                None => Vec::new(),
            };
            // jose builders: `new SignJWT(claims).setProtectedHeader({ alg })`.
            if function.kind() == "member_expression"
                && function
                    .child_by_field_name("property")
                    .is_some_and(|p| text(p, src) == "setProtectedHeader")
                && let Some(root_name) = function
                    .child_by_field_name("object")
                    .and_then(chain_root)
                    .and_then(|r| qualify(text(r, src), &bound))
                && (root_name == "jose" || root_name.starts_with("jose."))
            {
                assets.extend(property_str(arg(args, 0), "alg", src).and_then(jose));
            }
            for (rule, algorithm, parameter) in assets {
                let mut f = finding(rule, &algorithm, parameter, &site);
                if rule == "weak-hash" {
                    let function = literal::function_name(args, text_all, &literal::JAVASCRIPT);
                    hash_usage(&mut f, false, line, function);
                }
                analysis.push(f, span.clone());
            }
        }
        Some(analysis)
    }
}

/// `const { createHash, sign: rsaSign } = require('crypto')`.
fn bind_pattern(pattern: Node<'_>, module: &str, src: &[u8], bound: &mut HashMap<String, String>) {
    let mut cursor = pattern.walk();
    for child in pattern.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier_pattern" => {
                let name = text(child, src);
                bound.insert(name.to_string(), format!("{module}.{name}"));
            }
            "pair_pattern" => {
                let key = child.child_by_field_name("key").map(|k| text(k, src));
                let value = child.child_by_field_name("value");
                if let (Some(key), Some(value)) = (key, value)
                    && value.kind() == "identifier"
                {
                    bound.insert(text(value, src).to_string(), format!("{module}.{key}"));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Detection, Severity, Usage};

    fn analyze(script: &Script, rel: &str, src: &str) -> Analysis {
        script
            .analyze(rel, src, Context::Production, &Matches::default())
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
    fn node_crypto_through_require() {
        let src = "\
const crypto = require('node:crypto');
const { createHash, generateKeyPairSync: gen } = require('crypto');
const k = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
const e = gen('ec', { namedCurve: 'prime256v1' });
const h = createHash('md5').update(body).digest('hex');
const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
const b = crypto.createCipheriv('aes-128-ecb', key, null);
const x = crypto.createECDH('secp384r1');
const ct = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, data);
const m = require('crypto').createHash('sha1');
const p = crypto.generateKeyPairSync('ml-kem-768');
";
        let a = analyze(&JAVASCRIPT, "src/keys.js", src);
        assert_eq!(
            rows(&a),
            vec![
                row("rsa", 3, "RSA", Some("RSA-3072")),
                row("ecdsa-eddsa-dsa", 4, "ECDSA", Some("P-256")),
                row("weak-hash", 5, "MD5", None),
                row("weak-cipher", 6, "3DES", None),
                row("ecb-mode", 7, "ECB", None),
                row("ecdh-dh", 8, "ECDH", Some("P-384")),
                row("rsa", 9, "RSA", Some("PKCS #1 v1.5")),
                row("weak-hash", 10, "SHA-1", None),
                row("pqc-adoption", 11, "ML-KEM", Some("ML-KEM-768")),
            ]
        );
        assert!(a.findings.iter().all(|f| f.confidence == Confidence::High));
        assert!(a.findings.iter().all(|f| f.detection == Detection::Ast));
    }

    #[test]
    fn webcrypto_jose_and_jsonwebtoken_in_typescript() {
        let src = "\
import * as jose from 'jose';
import jwt from 'jsonwebtoken';
import { generateKeyPair } from 'jose';
const subtle = globalThis.crypto.subtle;
const kp = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, hash: 'SHA-256' }, true, ['encrypt']);
const ec = await subtle.importKey('spki', der, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
const d = await window.crypto.subtle.digest('SHA-1', data);
const token = await new jose.SignJWT(claims).setProtectedHeader({ alg: 'ES256' }).sign(key);
const pair = await generateKeyPair('RS384');
const t = jwt.sign(payload, key, { algorithm: 'RS256' });
const ok = jwt.verify(t, pub, { algorithms: ['HS256', 'ES512'] });
const enc = await subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
const sym = jwt.sign(payload, secret, { algorithm: 'HS256' });
";
        let a = analyze(&TYPESCRIPT, "src/auth.ts", src);
        assert_eq!(
            rows(&a),
            vec![
                row("rsa", 5, "RSA", Some("RSA-2048")),
                row("ecdsa-eddsa-dsa", 6, "ECDSA", Some("P-384")),
                row("weak-hash", 7, "SHA-1", None),
                row("ecdsa-eddsa-dsa", 8, "ECDSA", Some("P-256 with SHA-256")),
                row(
                    "ecdsa-eddsa-dsa",
                    9,
                    "RSA",
                    Some("PKCS #1 v1.5 with SHA-384")
                ),
                row(
                    "ecdsa-eddsa-dsa",
                    10,
                    "RSA",
                    Some("PKCS #1 v1.5 with SHA-256")
                ),
                row("ecdsa-eddsa-dsa", 11, "ECDSA", Some("P-521 with SHA-512")),
            ]
        );
    }

    #[test]
    fn typescript_import_require_and_tsx() {
        let ts = "import crypto = require('crypto');\nconst h = crypto.createHash('md5');\n";
        assert_eq!(
            rows(&analyze(&TYPESCRIPT, "a.ts", ts)),
            vec![row("weak-hash", 2, "MD5", None)]
        );
        let tsx = "\
import { createHash } from 'node:crypto';
export const Tag = () => <span>{createHash('sha1').update(x).digest('hex')}</span>;
";
        assert_eq!(
            rows(&analyze(&TSX, "a.tsx", tsx)),
            vec![row("weak-hash", 2, "SHA-1", None)]
        );
    }

    #[test]
    fn compiled_output_and_chains() {
        let src = "\
const crypto_1 = require(\"crypto\");
var import_crypto = __toESM(require(\"crypto\"));
const h1 = (0, crypto_1.createHash)(\"sha1\");
const h2 = import_crypto.default.createHash(\"md5\");
var hash = crypto_1
  .createHash('sha1')
  .update(body);
";
        let a = analyze(&JAVASCRIPT, "dist/index.js", src);
        assert_eq!(
            rows(&a),
            vec![
                row("weak-hash", 3, "SHA-1", None),
                row("weak-hash", 4, "MD5", None),
                row("weak-hash", 6, "SHA-1", None),
            ]
        );
        assert_eq!(a.spans[2], 5..=6);
    }

    #[test]
    fn checksums_are_info() {
        let src = "const { createHash } = require('crypto');\nconst etag = createHash('md5').update(body).digest('hex');\n";
        let a = analyze(&JAVASCRIPT, "a.js", src);
        assert_eq!(a.findings[0].usage, Some(Usage::NonSecurity));
        assert_eq!(a.findings[0].severity, Severity::Info);
    }

    #[test]
    fn unresolved_and_safe_calls_are_not_findings() {
        let src = "\
// crypto.createHash('md5') in a comment
/* generateKeyPairSync('rsa') */
const s = \"crypto.createHash('md5')\";
const h = require('crypto').createHash('sha256');
const c = require('crypto').createCipheriv('aes-256-gcm', key, iv);
const t = jwt.sign(p, k, { algorithm: 'RS256' });
";
        let a = analyze(&JAVASCRIPT, "a.js", src);
        assert!(rows(&a).is_empty(), "{:?}", rows(&a));
        assert_eq!(a.non_code.len(), 2);
        // A local `crypto` shadows the WebCrypto global.
        let shadow = "\
const crypto = makeTestDouble();
const d = crypto.subtle.digest('SHA-1', data);
crypto.createHash('md5');
";
        assert!(rows(&analyze(&JAVASCRIPT, "b.js", shadow)).is_empty());
    }

    #[test]
    fn files_that_do_not_parse_are_left_to_the_patterns() {
        let src = "const { createHash } = require('crypto');\nfunction (\n";
        assert!(
            JAVASCRIPT
                .analyze("broken.js", src, Context::Production, &Matches::default())
                .is_none()
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(cipher("DES-EDE3-CBC"), (Some("3DES"), false));
        assert_eq!(cipher("des-ecb"), (Some("DES"), true));
        assert_eq!(cipher("bf-cbc"), (Some("Blowfish"), false));
        assert_eq!(cipher("aes-256-ecb"), (None, true));
        assert_eq!(cipher("aes-256-gcm"), (None, false));
        assert_eq!(jose("HS256"), None);
        assert_eq!(jose("RS256").map(|a| a.0), Some("ecdsa-eddsa-dsa"));
        assert!(JAVASCRIPT.may_find("import { webcrypto } from 'node:crypto'"));
        assert!(!JAVASCRIPT.may_find("console.log('hello')"));
    }
}
