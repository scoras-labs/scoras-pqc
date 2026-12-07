// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Algorithm names in data files: JSON, YAML and TOML.
//!
//! A data file holds settings (`ssl_protocols: TLSv1`) and text (a
//! description, a prompt, a question with its expected answer) in the same
//! syntax, and the pattern rules match an algorithm name in both. The tree
//! tells them apart by the keys a value is under:
//!
//! - a comment is text, as in code;
//! - a value whose own key names cryptography (`ciphers`, `tls_min_version`,
//!   `kexAlgorithms`) is a setting, whatever it looks like, unless the key
//!   says it is text (`ssl_description`);
//! - any other value is read as a string in code is (see [`literal`]): a
//!   sentence or a regular expression is text; a command line, a directive
//!   or an assignment is a use (a script or a server configuration kept in
//!   a block of text is read line by line); a registered identifier
//!   (`RS256`, `ssh-rsa`) is a use;
//! - a short value is a use when a key above it names cryptography
//!   (`tls: {min: TLSv1}`), when it is next to a tool or a flag in a list
//!   (`[openssl, genrsa]`), when another key of its record is a
//!   cryptographic parameter (`curve`, `kty`), or when the record names it
//!   (`name: SSL_PROTOCOLS` next to `value: TLSv1`);
//! - any other short value is a name: inventory, as in code.
//!
//! Keys are left alone: a key that names an algorithm (`md5: ...`,
//! `enable_3des: true`) is reported as before. So is everything in a part
//! of the file that does not parse (templates).

use tree_sitter::{Language, Node, Parser};

use super::super::usage;
use super::literal::{self, Role, TextKind};

/// Node kinds of one data format.
pub struct Format {
    language: fn() -> Language,
    /// Scalars that hold text.
    strings: &'static [&'static str],
    /// Text over several lines, written as it is (YAML block scalars).
    blocks: &'static [&'static str],
    /// Key and value pairs: the `key` and `value` fields, or the first and
    /// second named children.
    pairs: &'static [&'static str],
    /// Tables, whose first child names the pairs below (TOML).
    tables: &'static [&'static str],
    /// Sequences.
    lists: &'static [&'static str],
}

static JSON: Format = Format {
    language: || tree_sitter_json::LANGUAGE.into(),
    strings: &["string"],
    blocks: &[],
    pairs: &["pair"],
    tables: &[],
    lists: &["array"],
};

static YAML: Format = Format {
    language: || tree_sitter_yaml::LANGUAGE.into(),
    strings: &[
        "plain_scalar",
        "double_quote_scalar",
        "single_quote_scalar",
        "block_scalar",
    ],
    blocks: &["block_scalar"],
    pairs: &["block_mapping_pair", "flow_pair"],
    tables: &[],
    lists: &["block_sequence", "flow_sequence"],
};

static TOML: Format = Format {
    language: || tree_sitter_toml_ng::LANGUAGE.into(),
    strings: &["string"],
    blocks: &[],
    pairs: &["pair"],
    tables: &["table", "table_array_element"],
    lists: &["array"],
};

/// The format of a data file, by extension.
pub fn format_for(rel: &str) -> Option<&'static Format> {
    let ext = rel.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    match ext.as_str() {
        "json" | "jsonc" => Some(&JSON),
        "yaml" | "yml" => Some(&YAML),
        "toml" => Some(&TOML),
        _ => None,
    }
}

/// Levels of the tree looked at above a value.
const MAX_DEPTH: usize = 64;

/// Keys that say their value is text about the subject, not a setting.
const TEXT_KEYS: &[&str] = &[
    "answer",
    "changelog",
    "comment",
    "comments",
    "desc",
    "description",
    "doc",
    "docs",
    "help",
    "label",
    "message",
    "msg",
    "note",
    "notes",
    "prompt",
    "question",
    "reason",
    "summary",
    "text",
    "title",
];

/// Keys of a record that describes a cryptographic object: the other values
/// of the record are its parameters.
const PARAMETER_KEYS: &[&str] = &[
    "alg",
    "algorithm",
    "algorithms",
    "bits",
    "cipher",
    "ciphers",
    "crv",
    "curve",
    "curves",
    "digest",
    "kex",
    "keysize",
    "kty",
    "mode",
    "modulus",
    "padding",
];

/// Keys whose value names what the record sets: `name: SSL_PROTOCOLS` next
/// to `value: TLSv1`.
const NAMING_KEYS: &[&str] = &[
    "env",
    "id",
    "key",
    "name",
    "option",
    "param",
    "parameter",
    "property",
    "setting",
    "var",
    "variable",
];

/// Keys of the value that such a record sets.
const VALUE_KEYS: &[&str] = &["default", "val", "value", "values"];

/// A value that names a setting is short: one identifier.
const MAX_NAME_CHARS: usize = 80;

/// What each pattern match inside a comment or a value is, by byte offset.
/// A match in a key, or where the file does not parse, is left out: the
/// finding stays as it is. `None` when the file cannot be parsed at all.
pub fn roles(format: &Format, text: &str, offsets: &[usize]) -> Option<Vec<(usize, Role)>> {
    let mut parser = Parser::new();
    parser.set_language(&(format.language)()).ok()?;
    let tree = parser.parse(text, None)?;
    let root = tree.root_node();
    let mut out: Vec<(usize, Role)> = Vec::new();
    for &at in offsets {
        if out.iter().any(|(o, _)| *o == at) {
            continue;
        }
        let Some(mut node) = root.descendant_for_byte_range(at, at) else {
            continue;
        };
        let role = loop {
            if node.is_error() || node.is_missing() {
                break None;
            }
            let kind = node.kind();
            if kind == "comment" {
                break Some(Role::Text);
            }
            if format.strings.contains(&kind) {
                break value_role(node, text, format, at);
            }
            match node.parent() {
                Some(p) => node = p,
                None => break None,
            }
        };
        if let Some(role) = role {
            out.push((at, role));
        }
    }
    Some(out)
}

/// The key of a pair or of a table.
fn key_of(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("key")
        .or_else(|| node.named_child(0))
}

/// The value of a pair.
fn value_of(pair: Node<'_>) -> Option<Node<'_>> {
    pair.child_by_field_name("value")
        .or_else(|| pair.named_child(1))
}

fn has_word(key: &str, list: &[&str]) -> bool {
    usage::words(key).iter().any(|w| list.contains(&w.as_str()))
}

/// A key that names cryptography and does not say its value is text.
fn names_setting(key: &str) -> bool {
    literal::names_cryptography(key) && !has_word(key, TEXT_KEYS)
}

/// One item of a list, as written: without the dash of a YAML sequence and
/// without quotes.
fn item(node: Node<'_>, src: &str) -> String {
    let text = literal::node_text(node, src).trim();
    let text = text.strip_prefix("- ").unwrap_or(text);
    literal::unquote(text).to_string()
}

/// What the other pairs of the record of `pair` say about its value:
/// whether one of them is a cryptographic parameter, or names the
/// cryptographic setting that this pair is the value of.
fn record_names(pair: Node<'_>, src: &str, format: &Format) -> bool {
    let Some(record) = pair.parent() else {
        return false;
    };
    let is_value = key_of(pair).is_some_and(|k| {
        let key = literal::unquote(literal::node_text(k, src)).to_ascii_lowercase();
        VALUE_KEYS.contains(&key.as_str())
    });
    literal::siblings(record, pair)
        .into_iter()
        .filter(|n| format.pairs.contains(&n.kind()))
        .any(|n| {
            let Some(key) = key_of(n) else {
                return false;
            };
            let key = literal::unquote(literal::node_text(key, src)).to_string();
            if has_word(&key, PARAMETER_KEYS) {
                return true;
            }
            is_value
                && NAMING_KEYS.contains(&key.to_ascii_lowercase().as_str())
                && value_of(n).is_some_and(|v| {
                    let value = literal::unquote(literal::node_text(v, src));
                    value.len() <= MAX_NAME_CHARS
                        && !value.contains(char::is_whitespace)
                        && literal::names_cryptography(value)
                })
        })
}

/// The role of the value `scalar`, which holds the match at `at`. `None`
/// for a key, and where the tree around the value is broken.
fn value_role(scalar: Node<'_>, src: &str, format: &Format, at: usize) -> Option<Role> {
    // The keys above the value, nearest first.
    let mut keys: Vec<&str> = Vec::new();
    let mut command = false;
    let mut record = false;
    let mut child = scalar;
    for _ in 0..MAX_DEPTH {
        let Some(parent) = child.parent() else {
            break;
        };
        if parent.is_error() {
            return None;
        }
        let kind = parent.kind();
        if format.pairs.contains(&kind) {
            let key = key_of(parent)?;
            if literal::holds(key, child) {
                return None;
            }
            if keys.is_empty() {
                record = record_names(parent, src, format);
            }
            keys.push(literal::node_text(key, src));
        } else if format.tables.contains(&kind) {
            if let Some(key) = key_of(parent).filter(|k| !format.pairs.contains(&k.kind())) {
                keys.push(literal::node_text(key, src));
            }
        } else if format.lists.contains(&kind) && keys.is_empty() {
            command |= literal::siblings(parent, child).into_iter().any(|n| {
                let value = item(n, src);
                literal::is_flag(&value) || literal::is_tool(&value)
            });
        }
        child = parent;
    }
    if keys.first().is_some_and(|k| names_setting(k)) {
        return Some(Role::Use);
    }
    // Text over several lines is read line by line: a script or a
    // configuration file kept in a value has commands on some lines and
    // prose on others.
    let line_start = src[..at].rfind('\n').map_or(0, |i| i + 1);
    let line_end = src[at..].find('\n').map_or(src.len(), |i| at + i);
    let from = scalar.start_byte().max(line_start);
    let to = scalar.end_byte().min(line_end);
    let line = src.get(from..to).unwrap_or("").trim();
    if format.blocks.contains(&scalar.kind()) && line.starts_with('#') {
        return Some(Role::Text);
    }
    let line = literal::unquote(line);
    Some(match literal::text_kind(line) {
        TextKind::Pattern | TextKind::Prose => Role::Text,
        TextKind::Embedded => Role::Use,
        TextKind::Short => {
            let whole = literal::unquote(literal::node_text(scalar, src));
            if literal::registered_identifier(whole) || literal::registered_identifier(line) {
                Role::Use
            } else if literal::in_a_sentence(src, scalar.byte_range(), at) {
                Role::Text
            } else if command || record || keys.iter().any(|k| names_setting(k)) {
                Role::Use
            } else {
                Role::Name
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Role::{Name, Text, Use};

    /// The role of the first `needle` of `src`.
    fn role(format: &Format, src: &str, needle: &str) -> Option<Role> {
        let at = src.find(needle).expect("needle in the source");
        roles(format, src, &[at])
            .expect("the source parses")
            .first()
            .map(|(_, r)| *r)
    }

    fn check(format: &Format, cases: &[(&str, &str, Option<Role>)]) {
        for (src, needle, want) in cases {
            assert_eq!(role(format, src, needle), *want, "{src}");
        }
    }

    #[test]
    fn formats_by_extension() {
        assert!(format_for("a/config.json").is_some());
        assert!(format_for("a/tsconfig.JSONC").is_some());
        assert!(format_for(".github/workflows/ci.yml").is_some());
        assert!(format_for("values.yaml").is_some());
        assert!(format_for("pyproject.toml").is_some());
        assert!(format_for("nginx.conf").is_none());
        assert!(format_for("Makefile").is_none());
    }

    #[test]
    fn json_values() {
        check(
            &JSON,
            &[
                // Settings: the key says so.
                (r#"{"tls": {"min_version": "TLSv1"}}"#, "TLSv1", Some(Use)),
                (
                    r#"{"server": {"ciphers": "HIGH MEDIUM RC4 and more"}}"#,
                    "RC4",
                    Some(Use),
                ),
                (r#"{"kex": {"preferred": ["x25519"]}}"#, "x25519", Some(Use)),
                (r#"{"jwt": {"algorithm": "ES256"}}"#, "ES256", Some(Use)),
                // A registered identifier, whatever the key.
                (
                    r#"{"accepted": ["ssh-rsa", "other"]}"#,
                    "ssh-rsa",
                    Some(Use),
                ),
                // Commands.
                (
                    r#"{"scripts": {"keys": "openssl ecparam -name prime256v1 -genkey"}}"#,
                    "prime256v1",
                    Some(Use),
                ),
                (
                    r#"{"args": ["ssh-keygen", "-t", "ed25519"]}"#,
                    "ed25519",
                    Some(Use),
                ),
                // A record that describes a key.
                (
                    r#"{"use": "sig", "name": "ECDSA", "curve": "P-256"}"#,
                    "ECDSA",
                    Some(Use),
                ),
                (
                    r#"[{"name": "SSL_PROTOCOLS", "value": "TLSv1 TLSv1.1"}]"#,
                    "TLSv1",
                    Some(Use),
                ),
                // Text.
                (
                    r#"{"question": "How does X25519 compare with a lattice key exchange?"}"#,
                    "X25519",
                    Some(Text),
                ),
                (
                    r#"{"tls": {"description": "The server still accepts TLSv1 from old clients"}}"#,
                    "TLSv1",
                    Some(Text),
                ),
                (
                    r#"{"pattern": "\\b(x25519|ecdh|dh)\\b"}"#,
                    "x25519",
                    Some(Text),
                ),
                // Names.
                (
                    r#"{"expected_keywords": ["X25519", "lattice"]}"#,
                    "X25519",
                    Some(Name),
                ),
                (r#"{"title": "X25519"}"#, "X25519", Some(Name)),
                (r#"{"name": "DES", "value": "x"}"#, "DES", Some(Name)),
                (
                    r#"{"name": "handshake-notes", "tags": ["TLSv1"]}"#,
                    "TLSv1",
                    Some(Name),
                ),
                (r#"{"ssl_description": "TLSv1"}"#, "TLSv1", Some(Name)),
                // Keys are left alone.
                (r#"{"x25519": {"enabled": true}}"#, "x25519", None),
                (
                    r#"{"md5": "d41d8cd98f00b204e9800998ecf8427e"}"#,
                    "md5",
                    None,
                ),
            ],
        );
    }

    #[test]
    fn json_with_comments_and_errors() {
        check(
            &JSON,
            &[
                (
                    "{\n  // TLSv1 was removed\n  \"a\": 1\n}",
                    "TLSv1",
                    Some(Text),
                ),
                // A template: the value is not in a tree that parses.
                (r#"{"a": {{ value | default("TLSv1") }} }"#, "TLSv1", None),
            ],
        );
    }

    #[test]
    fn yaml_values() {
        check(
            &YAML,
            &[
                ("ssl_protocols: TLSv1 TLSv1.1\n", "TLSv1", Some(Use)),
                ("tls:\n  min: TLSv1\n", "TLSv1", Some(Use)),
                (
                    "server:\n  ciphers:\n    - RC4-SHA\n    - \"DES-CBC3-SHA\"\n",
                    "DES",
                    Some(Use),
                ),
                (
                    "jobs:\n  build:\n    steps:\n      - run: openssl genrsa -des3 -out key.pem 2048\n",
                    "des3",
                    Some(Use),
                ),
                (
                    "steps:\n  - run: |\n      set -e\n      ssh-keygen -t ed25519 -f id\n",
                    "ed25519",
                    Some(Use),
                ),
                ("command: [ssh-keygen, -t, ecdsa]\n", "ecdsa", Some(Use)),
                (
                    "env:\n  - name: SSL_PROTOCOLS\n    value: \"TLSv1 TLSv1.1\"\n",
                    "TLSv1",
                    Some(Use),
                ),
                (
                    "environment:\n  - SSL_PROTOCOLS=TLSv1\n",
                    "TLSv1",
                    Some(Use),
                ),
                (
                    "data:\n  nginx.conf: |\n    ssl_protocols TLSv1 TLSv1.1;\n",
                    "TLSv1",
                    Some(Use),
                ),
                (
                    "allowed: {alg: ES256, extra: [ssh-rsa]}\n",
                    "ssh-rsa",
                    Some(Use),
                ),
                // Text.
                (
                    "# TLSv1 is off since the last release\nport: 443\n",
                    "TLSv1",
                    Some(Text),
                ),
                ("port: 443 # no TLSv1 here\n", "TLSv1", Some(Text)),
                (
                    "description: The gateway terminates TLSv1 for legacy clients only\n",
                    "TLSv1",
                    Some(Text),
                ),
                (
                    "system_prompt: |\n  You are a reviewer of cryptographic code.\n  Explain why X25519 alone is not enough today.\n",
                    "X25519",
                    Some(Text),
                ),
                (
                    "steps:\n  - run: |\n      # ed25519 keys only\n      make keys\n",
                    "ed25519",
                    Some(Text),
                ),
                (
                    "summary: >-\n  The service moved from ECDSA to a\n  hybrid scheme last year\n",
                    "ECDSA",
                    Some(Text),
                ),
                // Names.
                (
                    "steps:\n  - name: Generate ECDSA key\n",
                    "ECDSA",
                    Some(Name),
                ),
                ("topics: [X25519, lattices]\n", "X25519", Some(Name)),
                // Keys are left alone.
                ("sslv3: true\n", "sslv3", None),
                ("x25519:\n  enabled: true\n", "x25519", None),
            ],
        );
    }

    #[test]
    fn text_over_several_lines() {
        check(
            &YAML,
            &[
                // The last line of a sentence that wraps is short on its own.
                (
                    "policy:\n  tls:\n    help: >-\n      Allows client certificates signed with the legacy\n      SHA-1 message digests.\n",
                    "SHA-1",
                    Some(Text),
                ),
                // A list of names, one per line, is not a sentence.
                (
                    "policy:\n  tls:\n    suites: |\n      ECDHE-RSA-AES128-SHA\n      DES-CBC3-SHA\n",
                    "DES",
                    Some(Use),
                ),
                (
                    "notes: |\n  Words to look for\n\n  X25519\n  lattices\n",
                    "X25519",
                    Some(Name),
                ),
            ],
        );
    }

    #[test]
    fn toml_values() {
        check(
            &TOML,
            &[
                ("[tls]\nmin = \"TLSv1\"\n", "TLSv1", Some(Use)),
                (
                    "[server.tls.options]\nallowed = [\"TLSv1\", \"TLSv1.1\"]\n",
                    "TLSv1",
                    Some(Use),
                ),
                ("cipher_suites = \"RC4-SHA\"\n", "RC4", Some(Use)),
                ("[[key]]\ntype = \"ed25519\"\n", "ed25519", Some(Use)),
                ("signing = { method = \"ed25519\" }\n", "ed25519", Some(Use)),
                (
                    "cmd = [\"openssl\", \"dgst\", \"-md5\"]\n",
                    "md5",
                    Some(Use),
                ),
                ("# X25519 only\nport = 1\n", "X25519", Some(Text)),
                (
                    "[package]\ndescription = \"A small server that speaks X25519 and nothing else\"\n",
                    "X25519",
                    Some(Text),
                ),
                (
                    "[package]\nkeywords = [\"x25519\", \"server\"]\n",
                    "x25519",
                    Some(Name),
                ),
                (
                    "[package]\ndescription = \"\"\"\nNotes.\nopenssl ecparam -name prime256v1\n\"\"\"\n",
                    "prime256v1",
                    Some(Use),
                ),
            ],
        );
    }
}
