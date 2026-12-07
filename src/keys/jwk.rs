// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! JSON Web Keys (RFC 7517, key types of RFC 7518 and RFC 8037): a key, a
//! key set, or keys anywhere in a larger JSON document. Post-quantum keys
//! are recognized by their `alg` (`ML-DSA-65`).

use data_encoding::BASE64URL_NOPAD;
use serde_json::{Map, Value};

use super::{Encoding, Form, Key, Material, bits, oid, shown};

/// Deepest nesting searched for keys.
const MAX_DEPTH: usize = 16;

/// Every asymmetric key of a JSON text.
pub(super) fn keys(text: &str) -> Vec<Material> {
    let start = text.trim_start();
    if !(start.starts_with('{') || start.starts_with('[')) || !text.contains("\"kty\"") {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut objects = Vec::new();
    collect(&value, 0, &mut objects);
    objects
        .into_iter()
        .filter_map(|o| material(o, text))
        .collect()
}

fn collect<'a>(v: &'a Value, depth: usize, out: &mut Vec<&'a Map<String, Value>>) {
    if depth > MAX_DEPTH {
        return;
    }
    match v {
        Value::Object(m) if m.get("kty").is_some_and(Value::is_string) => out.push(m),
        Value::Object(m) => m.values().for_each(|v| collect(v, depth + 1, out)),
        Value::Array(a) => a.iter().for_each(|v| collect(v, depth + 1, out)),
        _ => {}
    }
}

fn material(m: &Map<String, Value>, text: &str) -> Option<Material> {
    let field = |k: &str| m.get(k).and_then(Value::as_str);
    let alg = field("alg");
    let post_quantum = alg.and_then(oid::post_quantum);
    let key = match (field("kty")?, post_quantum) {
        (_, Some(name)) => Key::PostQuantum(name),
        ("RSA", _) => Key::Rsa(field("n").and_then(|n| {
            let bytes = BASE64URL_NOPAD.decode(n.trim_end_matches('=').as_bytes());
            bits(&bytes.ok()?)
        })),
        ("EC", _) => Key::Ec(field("crv").map(shown)),
        ("OKP", _) => match field("crv")? {
            "Ed25519" => Key::Ed25519,
            "Ed448" => Key::Ed448,
            "X25519" => Key::X25519,
            "X448" => Key::X448,
            other => Key::Other(shown(other)),
        },
        // Symmetric keys are secrets, not key pairs.
        ("oct", _) => return None,
        (other, _) => Key::Other(shown(other)),
    };
    let private = m.contains_key("d") || m.contains_key("priv");
    let form = if private {
        Form::PrivateKey
    } else {
        Form::PublicKey
    };
    let mut out = Material::new(form, Encoding::Jwk, Some(key));
    out.kid = field("kid").map(shown).filter(|k| !k.is_empty());
    out.signing = match (field("use"), alg) {
        (Some("sig"), _) => Some(true),
        (Some("enc"), _) => Some(false),
        (_, Some(a)) if a.starts_with("RSA-OAEP") || a == "RSA1_5" || a.starts_with("ECDH-ES") => {
            Some(false)
        }
        (_, Some(_)) => Some(true),
        _ => None,
    };
    out.line = locate(m, text);
    out.end_line = out.line;
    Some(out)
}

/// The line of a key in the text, found by a public value it carries: the
/// key ID, or the start of its modulus or public point. Private values are
/// never searched for.
fn locate(m: &Map<String, Value>, text: &str) -> Option<usize> {
    let needle = ["kid", "n", "x", "pub"]
        .iter()
        .filter_map(|k| m.get(*k).and_then(Value::as_str))
        .find(|v| v.len() >= 4)?;
    let needle: String = needle.chars().take(32).collect();
    let at = text.find(&format!("\"{needle}"))?;
    Some(text[..at].bytes().filter(|&b| b == b'\n').count() + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsa_n(bits: usize) -> String {
        let mut n = vec![0x80];
        n.extend(vec![0x33; bits / 8 - 1]);
        BASE64URL_NOPAD.encode(&n)
    }

    #[test]
    fn key_sets() {
        let text = format!(
            r#"{{
  "keys": [
    {{"kty": "RSA", "kid": "signing-2026", "use": "sig", "alg": "RS256", "n": "{}", "e": "AQAB"}},
    {{"kty": "EC", "crv": "P-256", "x": "ZXhhbXBsZS1lYy14LWNvb3JkaW5hdGUtMzItYnl0ZXM", "y": "ZXhhbXBsZS1lYy15LWNvb3JkaW5hdGUtMzItYnl0ZXM"}},
    {{"kty": "OKP", "crv": "X25519", "use": "enc", "x": "ZXhhbXBsZS14MjU1MTktcHVibGljLXZhbHVlLTEyMzQ"}},
    {{"kty": "AKP", "alg": "ML-DSA-65", "pub": "bWxkc2EtNjUtcHVibGljLWtleS1ieXRlcw"}},
    {{"kty": "oct", "k": "c2VjcmV0"}}
  ]
}}"#,
            rsa_n(2048)
        );
        let keys = keys(&text);
        let found: Vec<(Option<Key>, Option<usize>, Option<bool>)> = keys
            .iter()
            .map(|m| (m.key.clone(), m.line, m.signing))
            .collect();
        assert_eq!(
            found,
            [
                (Some(Key::Rsa(Some(2048))), Some(3), Some(true)),
                (Some(Key::Ec(Some("P-256".into()))), Some(4), None),
                (Some(Key::X25519), Some(5), Some(false)),
                (Some(Key::PostQuantum("ML-DSA-65")), Some(6), Some(true)),
            ]
        );
        assert_eq!(keys[0].kid.as_deref(), Some("signing-2026"));
        assert!(keys.iter().all(|m| m.form == Form::PublicKey));
    }

    #[test]
    fn private_keys_and_nesting() {
        let text = r#"{"auth": {"signing_key": {"kty": "OKP", "crv": "Ed25519", "x": "ZXhhbXBsZS1lZDI1NTE5LXB1YmxpYy12YWx1ZS0xMjM", "d": "bm90LWEta2V5LXBsYWNlaG9sZGVyLWZvci10ZXN0cyE"}}}"#;
        let keys = keys(text);
        assert_eq!(keys.len(), 1);
        assert_eq!(
            (keys[0].form, keys[0].key.clone()),
            (Form::PrivateKey, Some(Key::Ed25519))
        );
    }

    #[test]
    fn json_that_holds_no_key() {
        assert!(keys(r#"{"name": "kty"}"#).is_empty());
        assert!(keys(r#"{"kty": 3}"#).is_empty());
        assert!(keys("kty: RSA").is_empty());
        assert!(keys(r#"{"kty": "RSA", broken"#).is_empty());
    }
}
