// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! What a string literal is to the code around it.
//!
//! The pattern rules match an algorithm name anywhere on a line. Inside a
//! string that name can be a parameter (`algorithms=["RS256"]`), a command
//! (`"ssh-keygen -t rsa"`), or only text: a sentence, a log message, a
//! keyword in a list, a regular expression that searches documents. The
//! syntax tree tells them apart:
//!
//! - [`Role::Text`]: a sentence, a regular expression or markup text. Naming
//!   an algorithm there is not using it, as in a comment;
//! - [`Role::Use`]: embedded code or configuration (a command line, a
//!   directive, a call), an import, or a short value that the code around it
//!   names as a cryptographic parameter: the function it is passed to, the
//!   keyword or key it is the value of, the variable it is assigned or
//!   compared to, the other keys of its object;
//! - [`Role::Name`]: a short value with none of that around it. It may still
//!   reach a cryptographic call somewhere else, so the finding stays in the
//!   report, as inventory with low confidence.
//!
//! The decision reads only the tree and the text of one file. It does not
//! follow a value to another statement.

use tree_sitter::Node;

use super::super::usage;
use super::Matches;

/// What a string literal is to the code around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Prose, a regular expression, markup text.
    Text,
    /// A short value that nothing around it names as cryptographic.
    Name,
    /// A parameter, a command, a directive or an import.
    Use,
}

/// Node kinds of one grammar, as far as strings are concerned.
pub(crate) struct Syntax {
    /// String literals.
    pub strings: &'static [&'static str],
    /// Code inside a string: what is under it is not the string.
    pub interpolations: &'static [&'static str],
    /// Text that is never a parameter: regular expression literals, markup.
    pub text: &'static [&'static str],
    /// Imports: a module named after an algorithm is a use of it.
    pub imports: &'static [&'static str],
    /// `(kind, field)`: the field names what the rest of the node holds (the
    /// callee of a call, the key of a pair, the target of an assignment).
    /// An empty field is the first named child.
    pub labels: &'static [(&'static str, &'static str)],
    /// Comparisons: the other operand names the string.
    pub comparisons: &'static [&'static str],
    /// `(case, switch, field)`: the value a switch compares its cases to.
    pub cases: &'static [(&'static str, &'static str, &'static str)],
    /// Arguments of a call: the other arguments name the string.
    pub arguments: &'static [&'static str],
    /// Lists of values: a command-line tool or a flag among the other
    /// elements makes the list an argument vector.
    pub lists: &'static [&'static str],
    /// `(container, pair, key field)`: the other keys of an object.
    pub records: &'static [(&'static str, &'static str, &'static str)],
    /// Return statements: the function they return from names the string.
    pub returns: &'static [&'static str],
    /// Functions, named by their `name` field or by what they are bound to.
    pub functions: &'static [&'static str],
    /// Classes: their header names their attributes.
    pub classes: &'static [&'static str],
    /// Callees whose first argument is a regular expression: an exact name,
    /// or a prefix when it ends with a dot.
    pub regex_callees: &'static [&'static str],
    /// Names in code: variables, fields, properties.
    pub identifiers: &'static [&'static str],
    /// `(kind, field)`: calls, and the field that holds what is called.
    pub calls: &'static [(&'static str, &'static str)],
    /// `(kind, field)`: member accesses, and the field that holds the
    /// object (`hashlib` in `hashlib.md5`).
    pub members: &'static [(&'static str, &'static str)],
}

pub(crate) const PYTHON: Syntax = Syntax {
    strings: &["string"],
    interpolations: &["interpolation"],
    text: &[],
    imports: &[
        "import_statement",
        "import_from_statement",
        "future_import_statement",
    ],
    labels: &[
        ("call", "function"),
        ("keyword_argument", "name"),
        ("pair", "key"),
        ("assignment", "left"),
        ("augmented_assignment", "left"),
        ("named_expression", "name"),
        ("default_parameter", "name"),
        ("typed_default_parameter", "name"),
        ("for_statement", "left"),
        ("for_in_clause", "left"),
        ("subscript", "value"),
    ],
    comparisons: &["comparison_operator"],
    cases: &[("case_clause", "match_statement", "subject")],
    arguments: &["argument_list"],
    lists: &["list", "tuple", "set"],
    records: &[("dictionary", "pair", "key")],
    returns: &["return_statement"],
    functions: &["function_definition"],
    classes: &["class_definition"],
    regex_callees: &["re.", "regex."],
    identifiers: &["identifier"],
    calls: &[("call", "function")],
    members: &[("attribute", "object")],
};

pub(crate) const JAVASCRIPT: Syntax = Syntax {
    strings: &["string", "template_string"],
    interpolations: &["template_substitution"],
    text: &["regex", "jsx_text"],
    imports: &["import_statement", "export_statement"],
    labels: &[
        ("call_expression", "function"),
        ("new_expression", "constructor"),
        ("pair", "key"),
        ("variable_declarator", "name"),
        ("assignment_expression", "left"),
        ("augmented_assignment_expression", "left"),
        ("assignment_pattern", "left"),
        ("field_definition", "property"),
        ("public_field_definition", "name"),
        ("property_signature", "name"),
        ("enum_assignment", "name"),
        ("type_alias_declaration", "name"),
        ("required_parameter", "pattern"),
        ("optional_parameter", "pattern"),
        ("jsx_attribute", ""),
        ("subscript_expression", "object"),
    ],
    comparisons: &["binary_expression"],
    cases: &[("switch_case", "switch_statement", "value")],
    arguments: &["arguments"],
    lists: &["array"],
    records: &[("object", "pair", "key")],
    returns: &["return_statement"],
    functions: &[
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "method_definition",
        "arrow_function",
    ],
    classes: &["class_declaration", "class", "abstract_class_declaration"],
    regex_callees: &["RegExp"],
    identifiers: &[
        "identifier",
        "property_identifier",
        "shorthand_property_identifier",
        "shorthand_property_identifier_pattern",
    ],
    calls: &[
        ("call_expression", "function"),
        ("new_expression", "constructor"),
    ],
    members: &[("member_expression", "object")],
};

pub(crate) const GO: Syntax = Syntax {
    strings: &["interpreted_string_literal", "raw_string_literal"],
    interpolations: &[],
    text: &[],
    imports: &["import_spec"],
    labels: &[
        ("call_expression", "function"),
        ("keyed_element", "key"),
        ("composite_literal", "type"),
        ("var_spec", "name"),
        ("const_spec", "name"),
        ("short_var_declaration", "left"),
        ("assignment_statement", "left"),
        ("index_expression", "operand"),
    ],
    comparisons: &["binary_expression"],
    cases: &[("expression_case", "expression_switch_statement", "value")],
    arguments: &["argument_list"],
    lists: &["literal_value"],
    records: &[("literal_value", "keyed_element", "key")],
    returns: &["return_statement"],
    functions: &["function_declaration", "method_declaration", "func_literal"],
    classes: &[],
    regex_callees: &["regexp."],
    identifiers: &["identifier", "field_identifier"],
    calls: &[("call_expression", "function")],
    members: &[("selector_expression", "operand")],
};

/// Words that make a name cryptographic: `algorithms`, `key_type`,
/// `ssl_version`, `set_ciphers`. Compared with the words of an identifier
/// (see [`usage::words`]), so `keywords` is not `key`.
const VOCABULARY: &[&str] = &[
    "aead",
    "agreement",
    "alg",
    "algo",
    "algorithm",
    "algorithms",
    "algos",
    "algs",
    "cbc",
    "crv",
    "curve",
    "curves",
    "dh",
    "dsa",
    "dtls",
    "ec",
    "ecc",
    "exchange",
    "gcm",
    "gpg",
    "group",
    "groups",
    "handshake",
    "hkdf",
    "import",
    "iv",
    "jose",
    "kdf",
    "kem",
    "kems",
    "kms",
    "kty",
    "mac",
    "md",
    "mode",
    "modes",
    "mtls",
    "nonce",
    "okp",
    "padding",
    "pbkdf",
    "pem",
    "pgp",
    "pkey",
    "proto",
    "protocol",
    "protocols",
    "require",
    "rsa",
    "scheme",
    "schemes",
    "secure",
    "security",
    "sha",
    "sig",
    "sigalg",
    "sigalgs",
    "sign",
    "signature",
    "signatures",
    "signed",
    "signer",
    "signing",
    "signs",
    "suite",
    "suites",
    "verification",
    "verifier",
    "verify",
    "verifying",
    "version",
    "versions",
];

/// Beginnings of cryptographic words: `cipheriv`, `cryptography`, `hashlib`,
/// `certificate`, `sshd`, `x509`.
const STEMS: &[&str] = &[
    "cert", "cipher", "crypt", "decipher", "decrypt", "digest", "ecdh", "ecdsa", "eddsa",
    "encrypt", "hash", "hmac", "hostkey", "jwe", "jwk", "jws", "jwt", "kex", "openssl", "pkcs",
    "privkey", "pubkey", "ssh", "ssl", "tls", "x509",
];

/// Words that start with `key` and are not about keys (`keytype`, `keyfile`
/// and `keyring` are).
const NOT_KEYS: &[&str] = &[
    "keybinding",
    "keybindings",
    "keyboard",
    "keyboards",
    "keycode",
    "keycodes",
    "keydown",
    "keyframe",
    "keyframes",
    "keymap",
    "keynote",
    "keypad",
    "keypress",
    "keystroke",
    "keystrokes",
    "keyup",
    "keyword",
    "keywords",
];

/// Command-line tools whose arguments name algorithms.
const TOOLS: &[&str] = &[
    "autossh",
    "certbot",
    "certutil",
    "cfssl",
    "cosign",
    "curl",
    "gpg",
    "gpg2",
    "keytool",
    "mkcert",
    "openssl",
    "rsync",
    "scp",
    "sftp",
    "ssh",
    "ssh-add",
    "ssh-keygen",
    "ssh-keyscan",
    "sshd",
    "step",
    "sudo",
    "wget",
];

/// How far up the tree a label is looked for.
const MAX_DEPTH: usize = 40;
/// How many other elements of a list, call or object are read.
const MAX_SIBLINGS: usize = 24;
/// How much of a label is read.
const MAX_LABEL_CHARS: usize = 200;

/// The role of what holds each pattern match of `matches`: a string, or,
/// for the matches of [`Matches::names`], a name in code. A match in code
/// that is a use (a call, an import), or in code interpolated into a string,
/// is left out.
pub(crate) fn roles(
    root: Node<'_>,
    src: &str,
    syntax: &Syntax,
    matches: &Matches,
) -> Vec<(usize, Role)> {
    let mut out = Vec::new();
    for &at in &matches.all {
        if out.iter().any(|(o, _)| *o == at) {
            continue;
        }
        let Some(leaf) = root.descendant_for_byte_range(at, at) else {
            continue;
        };
        let mut node = leaf;
        let role = loop {
            let kind = node.kind();
            if syntax.interpolations.contains(&kind) {
                break None;
            }
            if syntax.text.contains(&kind) {
                break Some(Role::Text);
            }
            if syntax.strings.contains(&kind) {
                break Some(string_role(node, src, syntax, at));
            }
            match node.parent() {
                Some(p) => node = p,
                None if matches.names.contains(&at) => break name_role(leaf, src, syntax),
                None => break None,
            }
        };
        if let Some(role) = role {
            out.push((at, role));
        }
    }
    out
}

/// How many statements at the top of a file are read for imports.
const MAX_TOP_LEVEL: usize = 400;

/// Whether the file imports the name of `leaf`: `from hashlib import md5`,
/// `const md5 = require('md5')`, `import "crypto/md5"`. Such a name is the
/// function or the module wherever it appears, also when it is passed on
/// without being called (`derive(md5, salt, password)`).
fn imported(leaf: Node<'_>, src: &str) -> bool {
    let name = node_text(leaf, src);
    let mut root = leaf;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let whole_word = |text: &str| {
        text.match_indices(name).any(|(i, _)| {
            let word = |c: char| c.is_alphanumeric() || c == '_';
            !text[..i].ends_with(word) && !text[i + name.len()..].starts_with(word)
        })
    };
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .take(MAX_TOP_LEVEL)
        .any(|statement| {
            let text = node_text(statement, src);
            (statement.kind().contains("import") || text.contains("require(")) && whole_word(text)
        })
}

/// The role of a name in code that a pattern matched: [`Role::Name`] when
/// it only names something (a variable, a parameter, a field of an object
/// that is not cryptographic, a constant being defined). `None`, a use,
/// when it is called (`md5(data)`, `self.sha1.update(b)`), imported, the
/// object of an access (`md5.digest_size`), or a member of something
/// cryptographic (`hashlib.sha1`, `hashes.SHA1`).
fn name_role(leaf: Node<'_>, src: &str, syntax: &Syntax) -> Option<Role> {
    if !syntax.identifiers.contains(&leaf.kind()) || imported(leaf, src) {
        return None;
    }
    let mut child = leaf;
    for _ in 0..MAX_DEPTH {
        let Some(parent) = child.parent() else {
            break;
        };
        let kind = parent.kind();
        if syntax.imports.contains(&kind) {
            return None;
        }
        let called = syntax.calls.iter().any(|(call, field)| {
            *call == kind
                && parent
                    .child_by_field_name(field)
                    .is_some_and(|f| holds(f, leaf))
        });
        let member = syntax
            .members
            .iter()
            .filter(|(member, _)| *member == kind)
            .filter_map(|(_, field)| parent.child_by_field_name(field))
            .any(|object| holds(object, leaf) || names_cryptography(node_text(object, src)));
        if called || member {
            return None;
        }
        if is_statement(kind) {
            break;
        }
        child = parent;
    }
    Some(Role::Name)
}

fn string_role(literal: Node<'_>, src: &str, syntax: &Syntax, at: usize) -> Role {
    if regex_argument(literal, src, syntax) {
        return Role::Text;
    }
    // A string over several lines is read line by line: a script or a
    // configuration file kept in a string has commands on some lines and
    // prose on others.
    let line_start = src[..at].rfind('\n').map_or(0, |i| i + 1);
    let line_end = src[at..].find('\n').map_or(src.len(), |i| at + i);
    let from = literal.start_byte().max(line_start);
    let to = literal.end_byte().min(line_end);
    let content = src.get(from..to).unwrap_or("");
    match text_kind(unquote(content)) {
        TextKind::Pattern | TextKind::Prose => Role::Text,
        TextKind::Embedded => Role::Use,
        TextKind::Short => {
            let whole = unquote(src.get(literal.byte_range()).unwrap_or(""));
            if registered_identifier(whole) {
                if refused(literal, src, syntax) {
                    Role::Name
                } else {
                    Role::Use
                }
            } else if in_a_sentence(src, literal.byte_range(), at) {
                Role::Text
            } else if labelled(literal, src, syntax) {
                Role::Use
            } else {
                Role::Name
            }
        }
    }
}

/// Lines of a paragraph looked at around a short line.
const MAX_PARAGRAPH_LINES: usize = 8;

/// Whether the short line of `at`, in the text `within` of several lines, is
/// a piece of a sentence that wraps: the lines around it, up to a blank line
/// or to a line of code or configuration, read as prose together with it.
pub(super) fn in_a_sentence(src: &str, within: std::ops::Range<usize>, at: usize) -> bool {
    let Some(text) = src.get(within.clone()) else {
        return false;
    };
    if !text.contains('\n') || !within.contains(&at) {
        return false;
    }
    let mut offset = 0;
    let mut lines: Vec<&str> = Vec::new();
    let mut own = 0;
    for line in text.split('\n') {
        if (offset..=offset + line.len()).contains(&(at - within.start)) {
            own = lines.len();
        }
        offset += line.len() + 1;
        lines.push(line.trim());
    }
    let ends = |l: &str| l.is_empty() || text_kind(unquote(l)) == TextKind::Embedded;
    let mut first = own;
    while first > 0 && own - first < MAX_PARAGRAPH_LINES && !ends(lines[first - 1]) {
        first -= 1;
    }
    let mut last = own;
    while last + 1 < lines.len() && last - own < MAX_PARAGRAPH_LINES && !ends(lines[last + 1]) {
        last += 1;
    }
    first < last && text_kind(unquote(&lines[first..=last].join(" "))) == TextKind::Prose
}

/// A string without its quotes and prefix letters (`r"..."`, `b'...'`).
pub(super) fn unquote(s: &str) -> &str {
    const QUOTES: [char; 3] = ['"', '\'', '`'];
    let s = s.trim();
    let start = match s.find(QUOTES) {
        Some(i) if i <= 3 && s[..i].chars().all(|c| "rRbBuUfF".contains(c)) => i,
        _ => 0,
    };
    s[start..].trim_matches(QUOTES)
}

/// The JOSE names of classical signatures: `RS256`, `ES384`, `PS512`.
fn jose_algorithm(s: &str) -> bool {
    let s = s.strip_suffix('K').unwrap_or(s);
    ["RS", "ES", "PS"].iter().any(|p| {
        s.strip_prefix(p)
            .is_some_and(|bits| matches!(bits, "256" | "384" | "512"))
    })
}

/// The segments of a hyphenated name, when each one is made of `allowed`
/// characters.
fn segments(s: &str, allowed: fn(char) -> bool) -> Option<Vec<&str>> {
    let parts: Vec<&str> = s.split('-').collect();
    parts
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(allowed))
        .then_some(parts)
}

/// A cipher transformation: `DES/CBC/PKCS5Padding`, `RSA/ECB/OAEPPadding`.
/// A path with two slashes is not one.
fn transformation(s: &str) -> bool {
    const MODES: [&str; 11] = [
        "CBC", "CCM", "CFB", "CFB8", "CTR", "CTS", "ECB", "GCM", "NONE", "OFB", "PCBC",
    ];
    let parts: Vec<&str> = s.split('/').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        && MODES.contains(&parts[1].to_ascii_uppercase().as_str())
}

/// A name that a protocol or a library registers, where the whole string is
/// the identifier: it is only ever a parameter, whatever the code around it
/// is called. A bare algorithm name (`X25519`, `MD5`) is not one: it is also
/// a word in a list of keywords.
///
/// - JOSE and WebCrypto: `RS256`, `RSA-OAEP`, `ECDH-ES`;
/// - OpenSSH: `ssh-rsa`, `ecdh-sha2-nistp256`, `diffie-hellman-group14-sha1`;
/// - TLS cipher suites: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`,
///   `ECDHE-RSA-AES128-GCM-SHA256`;
/// - signature algorithms: `sha256WithRSAEncryption`, `SHA256withECDSA`;
/// - cipher transformations and names: `DES/CBC/PKCS5Padding`,
///   `des-ede3-cbc`;
/// - named curves: `prime256v1`, `secp384r1`.
pub(super) fn registered_identifier(s: &str) -> bool {
    if s.is_empty() || s.contains(char::is_whitespace) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    let upper_or_digit: fn(char) -> bool = |c| c.is_ascii_uppercase() || c.is_ascii_digit();
    let lower_or_digit: fn(char) -> bool = |c| c.is_ascii_lowercase() || c.is_ascii_digit();
    const WEB: [&str; 4] = ["RSA-OAEP", "RSA-PSS", "RSASSA-", "ECDH-ES"];
    const SSH: [&str; 8] = [
        "ssh-",
        "sk-ssh-",
        "sk-ecdsa-",
        "ecdh-sha2-",
        "ecdsa-sha2-",
        "rsa-sha2-",
        "diffie-hellman-",
        "curve25519-sha",
    ];
    const CURVES: [&str; 5] = ["prime", "secp", "sect", "nistp", "brainpoolp"];
    const MODES: [&str; 9] = [
        "cbc", "ecb", "cfb", "cfb1", "cfb8", "ofb", "ctr", "ede", "ede3",
    ];
    jose_algorithm(s)
        || WEB.iter().any(|p| s.starts_with(p))
        || SSH.iter().any(|p| s.starts_with(p))
        || (s.starts_with("TLS_") && s.contains("_WITH_"))
        || segments(s, upper_or_digit).is_some_and(|p| p.len() >= 3)
        || (lower.contains("with") && (lower.contains("rsa") || lower.contains("dsa")))
        || transformation(s)
        || segments(&lower, lower_or_digit).is_some_and(|p| {
            // `des-ede3-cbc`, `aes-128-ecb`, `rc4-40`.
            p.len() >= 2
                && p.last().is_some_and(|last| {
                    MODES.contains(last)
                        || (p[0].len() <= 4 && last.chars().all(|c| c.is_ascii_digit()))
                })
        })
        || (CURVES.iter().any(|p| lower.starts_with(p))
            && lower.chars().any(|c| c.is_ascii_digit())
            && lower.chars().all(|c| c.is_ascii_alphanumeric()))
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum TextKind {
    /// A regular expression.
    Pattern,
    /// A sentence.
    Prose,
    /// A command line, a directive, a call: code or configuration in a string.
    Embedded,
    /// A short value: a name, a list of names.
    Short,
}

/// A command-line flag: `-t`, `--insecure`.
pub(super) fn is_flag(word: &str) -> bool {
    let rest = word.strip_prefix("--").or_else(|| word.strip_prefix('-'));
    rest.and_then(|r| r.chars().next())
        .is_some_and(|c| c.is_ascii_alphabetic())
}

/// A command-line tool, as written at the start of a command (lowercase:
/// `SSH` starts a sentence, `ssh` a command).
pub(super) fn is_tool(word: &str) -> bool {
    TOOLS.contains(&word.rsplit('/').next().unwrap_or(word))
}

/// The name of a directive, followed by its value: `ssl_protocols`,
/// `KexAlgorithms`, `ssl-default-bind-curves`.
fn is_directive(word: &str, words: usize) -> bool {
    if words < 2 {
        return false;
    }
    let identifier = |extra: char| {
        word.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == extra)
            && word.starts_with(|c: char| c.is_ascii_alphabetic())
    };
    if word.contains('_') && identifier('_') {
        return true;
    }
    // Camel case and hyphenated names also start sentences ("OpenSSL 3.5
    // enables ..."), so they count only in a short string.
    let capitals = word.chars().filter(char::is_ascii_uppercase).count();
    let lowercase = word.chars().any(|c| c.is_ascii_lowercase());
    words <= 3
        && ((capitals >= 2 && lowercase && identifier('_'))
            || (word.matches('-').count() >= 2 && identifier('-')))
}

/// Format placeholders (`{}`, `{name}`, `${value}`), replaced by a word, so
/// that their braces do not read as code.
fn without_placeholders(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        let dollar = rest[..open].ends_with('$');
        let Some(len) = rest[open..].find('}') else {
            break;
        };
        let inner = &rest[open + 1..open + len];
        let plain = inner.len() <= 60
            && inner
                .chars()
                .all(|c| c.is_alphanumeric() || "_.[]!:, ()".contains(c));
        if !(plain || dollar && !inner.contains('{')) {
            out.push_str(&rest[..=open]);
            rest = &rest[open + 1..];
            continue;
        }
        out.push_str(&rest[..open - usize::from(dollar)]);
        out.push('X');
        rest = &rest[open + len + 1..];
    }
    out.push_str(rest);
    out
}

/// Markup tags (`<p>`, `</a>`, `<a href="...">`), replaced by a space.
fn without_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let tag = after
            .starts_with(|c: char| c.is_ascii_alphabetic() || c == '/')
            .then(|| after.find(['<', '>']))
            .flatten()
            .filter(|&end| after[end..].starts_with('>'));
        out.push_str(&rest[..open]);
        match tag {
            Some(end) => {
                out.push(' ');
                rest = &after[end + 1..];
            }
            None => {
                out.push('<');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// From this many words on, a line that is mostly words is a sentence
/// whatever else is in it.
const SENTENCE_WORDS: usize = 8;

/// What one line of a string reads as.
pub(super) fn text_kind(line: &str) -> TextKind {
    let line = without_placeholders(line);
    let words: Vec<&str> = line.split_whitespace().collect();
    let Some(first) = words.first() else {
        return TextKind::Short;
    };
    let flags = words.iter().any(|w| is_flag(w));
    let bytes = line.as_bytes();
    let alternatives = (1..bytes.len().saturating_sub(1))
        .filter(|&i| {
            bytes[i] == b'|'
                && !bytes[i - 1].is_ascii_whitespace()
                && !bytes[i + 1].is_ascii_whitespace()
                && bytes[i - 1] != b'|'
                && bytes[i + 1] != b'|'
        })
        .count();
    if !flags
        && (alternatives >= 2
            || ["\\b", "(?i", "(?:", "\\d", "\\w", "\\s"]
                .iter()
                .any(|m| line.contains(m)))
    {
        return TextKind::Pattern;
    }
    if flags || is_tool(first) || is_directive(first, words.len()) {
        return TextKind::Embedded;
    }
    let wordlike = |w: &str| {
        let t = w.trim_matches(|c: char| !c.is_alphanumeric());
        !t.is_empty()
            && t.chars().any(char::is_alphabetic)
            && t.chars()
                .all(|c| c.is_alphabetic() || matches!(c, '-' | '\'' | '\u{2019}'))
    };
    // A long line that is mostly words is a sentence, even with markup or
    // an example in it (`<a href="...">`, `key=value`).
    let unmarked = without_tags(&line);
    let spoken: Vec<&str> = unmarked.split_whitespace().collect();
    if spoken.len() >= SENTENCE_WORDS
        && spoken.iter().filter(|w| wordlike(w)).count() * 4 >= spoken.len() * 3
    {
        return TextKind::Prose;
    }
    let plain = words.iter().filter(|w| wordlike(w)).count();
    let call = bytes
        .windows(2)
        .any(|w| (w[0].is_ascii_alphanumeric() || w[0] == b'_') && w[1] == b'(');
    if call || ["=", "{", "}", "::", "->"].iter().any(|m| line.contains(m)) {
        return TextKind::Embedded;
    }
    if words.len() >= 4 && plain * 5 >= words.len() * 3 {
        return TextKind::Prose;
    }
    TextKind::Short
}

/// Whether a name (an identifier, a key, a callee) is cryptographic.
pub(super) fn names_cryptography(text: &str) -> bool {
    let head: String = text.chars().take(MAX_LABEL_CHARS).collect();
    usage::words(&head).iter().any(|w| {
        VOCABULARY.contains(&w.as_str())
            || STEMS.iter().any(|s| w.starts_with(s))
            || (w.starts_with("key") && !NOT_KEYS.contains(&w.as_str()))
    })
}

pub(super) fn node_text<'a>(n: Node<'_>, src: &'a str) -> &'a str {
    src.get(n.byte_range()).unwrap_or("")
}

pub(super) fn holds(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

fn field<'t>(node: Node<'t>, name: &str) -> Option<Node<'t>> {
    if name.is_empty() {
        node.named_child(0)
    } else {
        node.child_by_field_name(name)
    }
}

/// The other named children of `parent`, up to [`MAX_SIBLINGS`].
pub(super) fn siblings<'t>(parent: Node<'t>, child: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = parent.walk();
    parent
        .named_children(&mut cursor)
        .filter(|n| n.id() != child.id())
        .take(MAX_SIBLINGS)
        .collect()
}

fn is_statement(kind: &str) -> bool {
    kind.ends_with("_statement")
        || kind.ends_with("_declaration")
        || kind.ends_with("_definition")
        || matches!(
            kind,
            "module" | "program" | "source_file" | "block" | "statement_block" | "class_body"
        )
}

/// Whether the operator of a binary expression compares its operands.
fn compares(node: Node<'_>) -> bool {
    node.child_by_field_name("operator").is_none_or(|op| {
        matches!(
            op.kind(),
            "==" | "===" | "!=" | "!==" | "in" | "not in" | "is" | "is not"
        )
    })
}

/// The name of the function `inner` is in: its `name` field, or what the
/// function is bound to (`const curve = () => ...`, `curve: function () {}`).
pub(super) fn function_name<'a>(inner: Node<'_>, src: &'a str, syntax: &Syntax) -> Option<&'a str> {
    let mut node = inner;
    for _ in 0..MAX_DEPTH {
        node = node.parent()?;
        if !syntax.functions.contains(&node.kind()) {
            continue;
        }
        if let Some(name) = node.child_by_field_name("name") {
            return Some(node_text(name, src));
        }
        let owner = node.parent()?;
        return syntax
            .labels
            .iter()
            .filter(|(kind, _)| *kind == owner.kind())
            .filter_map(|(_, f)| field(owner, f))
            .find(|n| !holds(*n, node))
            .map(|n| node_text(n, src));
    }
    None
}

/// The header of the class that `statement` is a member of: its name and
/// what it extends, up to its body.
fn class_header<'a>(statement: Node<'_>, src: &'a str, syntax: &Syntax) -> Option<&'a str> {
    let mut node = statement;
    for _ in 0..2 {
        node = node.parent()?;
        if syntax.classes.contains(&node.kind()) {
            let body = node.child_by_field_name("body")?;
            return src.get(node.start_byte()..body.start_byte());
        }
    }
    None
}

/// Whether the string is the first argument of a call that compiles a
/// regular expression.
fn regex_argument(literal: Node<'_>, src: &str, syntax: &Syntax) -> bool {
    let mut child = literal;
    for _ in 0..4 {
        let Some(parent) = child.parent() else {
            return false;
        };
        if syntax.arguments.contains(&parent.kind()) {
            let first = parent.named_child(0).is_some_and(|n| n.id() == child.id());
            let callee = parent.parent().and_then(|call| {
                syntax
                    .labels
                    .iter()
                    .filter(|(kind, _)| *kind == call.kind())
                    .find_map(|(_, f)| field(call, f))
            });
            return first
                && callee.is_some_and(|c| {
                    let name = node_text(c, src);
                    syntax.regex_callees.iter().any(|r| {
                        if r.ends_with('.') {
                            name.starts_with(r)
                        } else {
                            name == *r
                        }
                    })
                });
        }
        child = parent;
    }
    false
}

/// Words of a name that say its values are refused.
const REFUSAL: &[&str] = &[
    "refused",
    "forbidden",
    "denied",
    "denylist",
    "blocked",
    "blocklist",
    "blacklist",
    "blacklisted",
    "disallowed",
    "rejected",
    "banned",
    "prohibited",
    "unsupported",
];

/// Whether the string is a value kept under a name that says it is refused:
/// `REFUSED = new Set(["RSA-OAEP"])`, `forbidden_algorithms = ["ssh-rsa"]`.
/// The name it is kept under is the nearest one above it, up to the
/// statement it is in.
fn refused(literal: Node<'_>, src: &str, syntax: &Syntax) -> bool {
    let mut child = literal;
    for _ in 0..MAX_DEPTH {
        let Some(parent) = child.parent() else {
            return false;
        };
        let kind = parent.kind();
        let says_so = syntax
            .labels
            .iter()
            .filter(|(k, _)| *k == kind && !syntax.calls.iter().any(|(call, _)| call == k))
            .filter_map(|(_, f)| field(parent, f))
            .any(|n| {
                !holds(n, child)
                    && usage::words(node_text(n, src))
                        .iter()
                        .any(|w| REFUSAL.contains(&w.as_str()))
            });
        if says_so {
            return true;
        }
        if is_statement(kind) {
            return false;
        }
        child = parent;
    }
    false
}

/// Whether the code around a short string names it as cryptographic.
fn labelled(literal: Node<'_>, src: &str, syntax: &Syntax) -> bool {
    let mut child = literal;
    // The string is the value itself (possibly in a list), not an argument
    // of a call or an operand on the way up.
    let mut direct = true;
    for _ in 0..MAX_DEPTH {
        let Some(parent) = child.parent() else {
            return false;
        };
        let kind = parent.kind();
        if syntax.imports.contains(&kind) {
            return true;
        }
        let named = syntax
            .labels
            .iter()
            .filter(|(k, _)| *k == kind)
            .filter_map(|(_, f)| field(parent, f))
            .any(|n| !holds(n, child) && names_cryptography(node_text(n, src)));
        if named {
            return true;
        }
        if syntax.comparisons.contains(&kind)
            && compares(parent)
            && siblings(parent, child)
                .iter()
                .any(|n| names_cryptography(node_text(*n, src)))
        {
            return true;
        }
        for (case, switch, value) in syntax.cases {
            if *case != kind {
                continue;
            }
            let mut owner = parent;
            for _ in 0..3 {
                let Some(up) = owner.parent() else { break };
                owner = up;
                if owner.kind() == *switch {
                    if field(owner, value).is_some_and(|n| names_cryptography(node_text(n, src))) {
                        return true;
                    }
                    break;
                }
            }
        }
        if syntax.arguments.contains(&kind)
            && siblings(parent, child).iter().any(|n| {
                let text = node_text(*n, src);
                let value = unquote(text);
                is_flag(value) || is_tool(value) || names_cryptography(text)
            })
        {
            return true;
        }
        // Another string of a list counts only as part of a command: a list
        // of keywords also has `"TLS"` in it. A name next to the string
        // counts: `(EcdsaKey, "ecdsa")`.
        if syntax.lists.contains(&kind)
            && siblings(parent, child).iter().any(|n| {
                let text = node_text(*n, src);
                let value = unquote(text);
                is_flag(value) || is_tool(value) || (value == text && names_cryptography(text))
            })
        {
            return true;
        }
        for (container, pair, key) in syntax.records {
            if *container == kind
                && siblings(parent, child)
                    .iter()
                    .filter(|n| n.kind() == *pair)
                    .filter_map(|n| field(*n, key))
                    .any(|n| names_cryptography(node_text(n, src)))
            {
                return true;
            }
        }
        // What a function returns is named by the function, when the string
        // is what it returns: `return "x25519"`, not `return f("x25519")`.
        if syntax.returns.contains(&kind) {
            return direct && function_name(parent, src, syntax).is_some_and(names_cryptography);
        }
        if is_statement(kind) {
            // An attribute of a class is named by the class and what it
            // extends: `name = "3DES"` in `class TripleDES(BlockCipher)`.
            return class_header(parent, src, syntax).is_some_and(names_cryptography);
        }
        direct &= syntax.lists.contains(&kind)
            || matches!(
                kind,
                "expression_list" | "parenthesized_expression" | "concatenated_string"
            );
        child = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::{Language, Parser};

    /// The role of what holds the first `needle` of `src`: a string, or,
    /// with `names`, a name in code. `None` when that place is a use.
    fn role_of(
        language: Language,
        syntax: &Syntax,
        src: &str,
        needle: &str,
        names: bool,
    ) -> Option<Role> {
        let mut parser = Parser::new();
        parser.set_language(&language).unwrap();
        let tree = parser.parse(src, None).unwrap();
        assert!(!tree.root_node().has_error(), "does not parse: {src}");
        let at = src
            .find(needle)
            .unwrap_or_else(|| panic!("no {needle} in {src}"));
        let matches = Matches {
            all: vec![at],
            names: if names { vec![at] } else { Vec::new() },
        };
        roles(tree.root_node(), src, syntax, &matches)
            .first()
            .map(|(_, r)| *r)
    }

    fn role(language: Language, syntax: &Syntax, src: &str, needle: &str) -> Option<Role> {
        role_of(language, syntax, src, needle, false)
    }

    #[test]
    fn names_in_code() {
        use Role::Name;
        let python: Language = tree_sitter_python::LANGUAGE.into();
        let cases = [
            // Names of things that hold a digest.
            (
                "session = Session(config_md5=settings.md5)\n",
                "md5=",
                Some(Name),
            ),
            (
                "session = Session(config_md5=settings.md5)\n",
                "md5)",
                Some(Name),
            ),
            ("class Kind(Enum):\n    MD5 = 2\n", "MD5", Some(Name)),
            (
                "def check(self, sha1: bytes) -> bool:\n    return True\n",
                "sha1",
                Some(Name),
            ),
            ("assert md5 == expected\n", "md5", Some(Name)),
            ("upload(body, md5=digest)\n", "md5", Some(Name)),
            ("self.sha1 = None\n", "sha1", Some(Name)),
            // Uses: called, imported, the object of an access, a member of
            // something cryptographic.
            ("h = md5(data)\n", "md5", None),
            ("h = _md5(data).hexdigest()\n", "md5", None),
            ("h = self.sha1.digest()\n", "sha1", None),
            ("n = md5.digest_size\n", "md5", None),
            ("from hashlib import md5\n", "md5", None),
            ("run(algorithm=hashlib.sha1)\n", "sha1", None),
            // An imported name is the function wherever it is passed on.
            (
                "from hashlib import md5\n\nkey = derive(md5, salt, password)\n",
                "md5,",
                None,
            ),
            (
                "from hashlib import md5, sha1\n\nBY_LENGTH = {32: md5, 40: sha1}\n",
                "sha1}",
                None,
            ),
            ("ok = isinstance(a, hashes.SHA1)\n", "SHA1", None),
        ];
        for (src, needle, want) in cases {
            assert_eq!(
                role_of(python.clone(), &PYTHON, src, needle, true),
                want,
                "{src}"
            );
            // Without the rule saying so, a name in code is never a role.
            assert_eq!(
                role_of(python.clone(), &PYTHON, src, needle, false),
                None,
                "{src}"
            );
        }
        let javascript: Language = tree_sitter_javascript::LANGUAGE.into();
        let cases = [
            ("const row = { md5, size };\n", "md5", Some(Name)),
            ("if (file.sha1 !== expected) retry();\n", "sha1", Some(Name)),
            ("const h = md5(body);\n", "md5", None),
            ("const h = hashes.sha1(body);\n", "sha1", None),
            ("const h = new MD5().update(body);\n", "MD5", None),
            (
                "const md5 = require('md5');\nconst opts = { hash: md5 };\n",
                "md5 }",
                None,
            ),
        ];
        for (src, needle, want) in cases {
            assert_eq!(
                role_of(javascript.clone(), &JAVASCRIPT, src, needle, true),
                want,
                "{src}"
            );
        }
        let go: Language = tree_sitter_go::LANGUAGE.into();
        let cases = [
            (
                "package a\n\ntype File struct {\n\tSha1 string\n}\n",
                "Sha1",
                Some(Name),
            ),
            (
                "package a\n\nfunc f(o Object) string {\n\treturn o.Md5\n}\n",
                "Md5",
                Some(Name),
            ),
            (
                "package a\n\nfunc f(b []byte) [16]byte {\n\treturn md5.Sum(b)\n}\n",
                "md5",
                None,
            ),
            ("package a\n\nvar n = sha1.Size\n", "sha1", None),
        ];
        for (src, needle, want) in cases {
            assert_eq!(role_of(go.clone(), &GO, src, needle, true), want, "{src}");
        }
    }

    fn py(src: &str, needle: &str) -> Option<Role> {
        role(tree_sitter_python::LANGUAGE.into(), &PYTHON, src, needle)
    }

    fn js(src: &str, needle: &str) -> Option<Role> {
        role(
            tree_sitter_typescript::LANGUAGE_TSX.into(),
            &JAVASCRIPT,
            src,
            needle,
        )
    }

    fn go(src: &str, needle: &str) -> Option<Role> {
        let src = format!("package m\n{src}\n");
        role(tree_sitter_go::LANGUAGE.into(), &GO, &src, needle)
    }

    #[test]
    fn lines_of_text() {
        use TextKind::*;
        let cases = [
            (
                "Schedule: deprecated in 2030 and disallowed in 2035 for RSA and ECDSA.",
                Prose,
            ),
            ("SSH access with an Ed25519 or RSA key", Prose),
            ("Generating ed25519 key for %s", Prose),
            ("Chave {tipo} gerada com Ed25519 para o host", Prose),
            (
                "unsupported curve ${name}: use prime256v1 or secp384r1",
                Prose,
            ),
            (
                "<p>The digest of the body, as MD5. See <a href=\"https://example.com/\">the guide</a> for more about it.</p>",
                Prose,
            ),
            (
                "Set mode=legacy only when the old clients that still need 3DES cannot be upgraded",
                Prose,
            ),
            ("cryptograph|quantum.safe|hybrid tls|x25519", Pattern),
            (r"\b(?:rsa|ecdsa)\b", Pattern),
            ("ssh-keygen -t rsa -b 4096 -f id_rsa", Embedded),
            ("openssl genrsa 2048", Embedded),
            ("/usr/bin/openssl dgst sha1 file", Embedded),
            ("ps aux|grep ssh|wc -l", Embedded),
            ("SELECT md5(password) FROM users WHERE id = 1", Embedded),
            (
                "SELECT name FROM users WHERE token = %s AND active = 1 AND md5(name) = %s",
                Embedded,
            ),
            (
                "openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes",
                Embedded,
            ),
            ("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", Embedded),
            ("KexAlgorithms diffie-hellman-group1-sha1", Embedded),
            ("ssl-default-bind-curves X25519", Embedded),
            ("MinProtocol = TLSv1", Embedded),
            (r#"{"alg": "RS256", "typ": "JWT"}"#, Embedded),
            ("X25519", Short),
            ("ECDHE-RSA-AES128-GCM-SHA256", Short),
            ("Elliptic Curve DH", Short),
            ("RSA and ECDSA", Short),
            ("", Short),
        ];
        for (line, want) in cases {
            assert_eq!(text_kind(line), want, "{line}");
        }
    }

    #[test]
    fn sentences_that_wrap() {
        let check = |text: &str, needle: &str| {
            let at = text.find(needle).expect("needle in the text");
            in_a_sentence(text, 0..text.len(), at)
        };
        // The last line of a paragraph is short on its own.
        let wrapped = "The client certificates may be signed with a legacy\nSHA-1 message digest.";
        assert!(check(wrapped, "SHA-1"));
        // One line, a list of names, or a line next to a command: not prose.
        assert!(!check("SHA-1 message digest.", "SHA-1"));
        assert!(!check("ECDHE-RSA-AES128-SHA\nDES-CBC3-SHA\nRC4-SHA", "DES"));
        assert!(!check("openssl dgst -sha256 a.tar\nmd5 fallback", "md5"));
        // A blank line ends the paragraph.
        let apart = "The old clients are few and they are going away.\n\nX25519 only";
        assert!(!check(apart, "X25519"));
    }

    #[test]
    fn markup_tags() {
        assert_eq!(
            without_tags("<p>See <a href=\"x\">the guide</a>.</p>"),
            " See  the guide . "
        );
        assert_eq!(without_tags("a < b and Vec<u8> c"), "a < b and Vec  c");
        assert_eq!(without_tags("1 <2 <b"), "1 <2 <b");
    }

    #[test]
    fn quotes_and_prefixes() {
        assert_eq!(unquote(r#""X25519""#), "X25519");
        assert_eq!(unquote("rb'x25519'"), "x25519");
        assert_eq!(unquote("`uses x25519`"), "uses x25519");
        assert_eq!(unquote(r#""""first line"#), "first line");
        // A middle line of a long string starts with any letter.
        assert_eq!(unquote("full of bugs"), "full of bugs");
        assert!(jose_algorithm("RS256") && jose_algorithm("ES256K") && jose_algorithm("PS512"));
        assert!(!jose_algorithm("HS256") && !jose_algorithm("RS1") && !jose_algorithm("ES"));
    }

    #[test]
    fn values_kept_under_a_name_that_refuses_them() {
        use Role::{Name, Use};
        // A registered identifier is a parameter where nothing says more.
        assert_eq!(
            js("const accepted = new Set([\"RSA-OAEP\"]);\n", "RSA-OAEP"),
            Some(Use)
        );
        for src in [
            "export const REFUSED = new Set([\"RSA-OAEP\", \"ECDH-ES\"]);\n",
            "const forbiddenAlgorithms = [\"RSA-OAEP\"];\n",
            "const policy = { denied: [\"RSA-OAEP\"] };\n",
        ] {
            assert_eq!(js(src, "RSA-OAEP"), Some(Name), "{src}");
        }
        assert_eq!(
            py(
                "BLOCKED_KEY_TYPES = (\"ssh-rsa\", \"ssh-dss\")\n",
                "ssh-rsa"
            ),
            Some(Name)
        );
        assert_eq!(
            go("var rejected = []string{\"ssh-rsa\"}", "ssh-rsa"),
            Some(Name)
        );
        // The name of a call says nothing about what it is given.
        assert_eq!(
            js("const key = await unsupported(\"RSA-OAEP\");\n", "RSA-OAEP"),
            Some(Use)
        );
    }

    #[test]
    fn registered_identifiers() {
        for id in [
            "RS256",
            "RSA-OAEP",
            "ECDH-ES",
            "ssh-rsa",
            "ssh-ed25519",
            "ecdh-sha2-nistp521",
            "ecdsa-sha2-nistp256",
            "diffie-hellman-group14-sha1",
            "curve25519-sha256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "ECDHE-RSA-AES128-GCM-SHA256",
            "DES-CBC3-SHA",
            "sha256WithRSAEncryption",
            "SHA256withECDSA",
            "ecdsa-with-SHA256",
            "DES/CBC/PKCS5Padding",
            "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
            "des-ede3-cbc",
            "aes-128-ecb",
            "rc4-40",
            "prime256v1",
            "secp384r1",
            "brainpoolP256r1",
        ] {
            assert!(registered_identifier(id), "{id}");
        }
        for name in [
            "X25519",
            "Ed25519",
            "ECDSA",
            "ECDHE",
            "MD5",
            "sha1",
            "3DES",
            "Blowfish",
            "TLSv1",
            "sha1-current",
            "GENERATE-MD5",
            "Elliptic Curve DH",
            "crypto/curve25519/curve25519.c",
            "src/ecdsa/verify.rs",
            "",
        ] {
            assert!(!registered_identifier(name), "{name}");
        }
    }

    #[test]
    fn cryptographic_names() {
        for name in [
            "algorithms",
            "jwt.decode",
            "key_type",
            "keyType",
            "ctx.set_ciphers",
            "createCipheriv",
            "ssl_version",
            "minVersion",
            "hashlib",
            "KexAlgorithms",
            "HostKeyAlgorithms",
            "opts[\"curve\"]",
            "tls.Config",
            "require",
            "keytype",
            "keyfile",
            "EcdsaKey",
        ] {
            assert!(names_cryptography(name), "{name}");
        }
        for name in [
            "keywords",
            "print",
            "logger.info",
            "q_upper",
            "name",
            "any",
            "topics",
            "labels",
        ] {
            assert!(!names_cryptography(name), "{name}");
        }
    }

    #[test]
    fn python_strings() {
        use Role::*;
        let cases: &[(&str, &str, Option<Role>)] = &[
            (
                "opts = {\"algorithms\": [\"RS256\"]}\n",
                "\"RS256\"",
                Some(Use),
            ),
            ("ALLOWED = [\"RS256\"]\n", "\"RS256\"", Some(Use)),
            (
                "x = jwt.decode(t, k, algorithms=[\"ES256\"])\n",
                "\"ES256\"",
                Some(Use),
            ),
            (
                "ctx.set_ecdh_curve(\"prime256v1\")\n",
                "prime256v1",
                Some(Use),
            ),
            (
                "subprocess.run([\"openssl\", \"genpkey\", \"-algorithm\", \"ED25519\"])\n",
                "ED25519",
                Some(Use),
            ),
            (
                "os.system(\"ssh-keygen -t ed25519 -f key\")\n",
                "ed25519",
                Some(Use),
            ),
            ("def f(curve=\"x25519\"):\n    pass\n", "x25519", Some(Use)),
            (
                "def kex_algorithm():\n    return \"x25519\"\n",
                "x25519",
                Some(Use),
            ),
            ("if kex == \"x25519\":\n    pass\n", "x25519", Some(Use)),
            (
                "if \"ECDHE\" in cipher_name:\n    pass\n",
                "ECDHE",
                Some(Use),
            ),
            ("opts[\"curve\"] = \"x25519\"\n", "x25519", Some(Use)),
            (
                "params = {\"name\": \"ECDH\", \"namedCurve\": \"P-256\"}\n",
                "ECDH",
                Some(Use),
            ),
            (
                "p.add_argument(\"--kex\", choices=[\"x25519\", \"mlkem\"])\n",
                "x25519",
                Some(Use),
            ),
            (
                "match key_type:\n    case \"ed25519\":\n        pass\n",
                "ed25519",
                Some(Use),
            ),
            (
                "TOPIC = re.compile(r\"cryptograph|hybrid tls|x25519\", re.I)\n",
                "x25519",
                Some(Text),
            ),
            (
                "log.info(\"Generating an ed25519 key for the new host\")\n",
                "ed25519",
                Some(Text),
            ),
            (
                "posture = \"Zero trust, automatic TLS and SSH with an Ed25519 key\"\n",
                "Ed25519",
                Some(Text),
            ),
            (
                "if any(k in q for k in [\"ECDHE\", \"TLS\", \"DRAFT\"]):\n    pass\n",
                "ECDHE",
                Some(Name),
            ),
            (
                "expected = [\n    \"X25519\",\n    \"Ed25519\",\n]\n",
                "X25519",
                Some(Name),
            ),
            ("print(\"x25519\")\n", "x25519", Some(Name)),
            (
                "HELP = \"\"\"The service accepts keys of two kinds, the old\nRSA ones and Ed25519.\n\"\"\"\n",
                "Ed25519",
                Some(Text),
            ),
            ("m.add_string(\"ssh-dss\")\n", "ssh-dss", Some(Use)),
            (
                "if keytype == \"ed25519\":\n    pass\n",
                "ed25519",
                Some(Use),
            ),
            (
                "KINDS = [(EcdsaKey, \"ecdsa\"), (Other, \"x\")]\n",
                "\"ecdsa",
                Some(Use),
            ),
            (
                "class TripleDES(BlockCipherAlgorithm):\n    name = \"3DES\"\n",
                "3DES",
                Some(Use),
            ),
            (
                "class Printer(Device):\n    name = \"DES\"\n",
                "DES",
                Some(Name),
            ),
            (
                "def about_key_exchange(q):\n    return any(t in q for t in (\"X25519\", \"ECDH\"))\n",
                "X25519",
                Some(Name),
            ),
            ("s = f\"curve {x25519_curve} ok\"\n", "x25519_curve", None),
            ("x25519 = load()\n", "x25519", None),
        ];
        for &(src, needle, want) in cases {
            assert_eq!(py(src, needle), want, "{src}");
        }
    }

    #[test]
    fn python_long_strings_are_read_by_line() {
        let src = "SCRIPT = \"\"\"\nThis host still accepts RSA keys for old clients.\nssh-keygen -t rsa -b 4096\n\"\"\"\n";
        assert_eq!(py(src, "RSA keys"), Some(Role::Text));
        assert_eq!(py(src, "rsa -b"), Some(Role::Use));
    }

    #[test]
    fn javascript_and_typescript_strings() {
        use Role::*;
        let cases: &[(&str, &str, Option<Role>)] = &[
            (
                "const a = { name: \"ECDH\", namedCurve: \"P-256\" };\n",
                "ECDH",
                Some(Use),
            ),
            ("const kex = 'x25519';\n", "x25519", Some(Use)),
            ("if (kex === 'x25519') {}\n", "x25519", Some(Use)),
            (
                "switch (keyType) { case 'ed25519': break; }\n",
                "ed25519",
                Some(Use),
            ),
            (
                "function curve() { return 'prime256v1'; }\n",
                "prime256v1",
                Some(Use),
            ),
            (
                "const curve = () => { return 'prime256v1'; };\n",
                "prime256v1",
                Some(Use),
            ),
            ("class A { alg = 'RS256'; }\n", "'RS256'", Some(Use)),
            ("type Alg = 'RS256' | 'ES256';\n", "'ES256'", Some(Use)),
            (
                "const lib = require('@noble/curves/ed25519');\n",
                "ed25519",
                Some(Use),
            ),
            (
                "import { sign } from '@noble/curves/ed25519';\n",
                "ed25519'",
                Some(Use),
            ),
            (
                "const e = <Token alg=\"RS256\" />;\n",
                "\"RS256\"",
                Some(Use),
            ),
            ("const re = /x25519|ecdh/i;\n", "x25519", Some(Text)),
            (
                "const re = new RegExp('x25519|ecdh');\n",
                "x25519",
                Some(Text),
            ),
            (
                "const e = <p>We use X25519 for keys</p>;\n",
                "X25519",
                Some(Text),
            ),
            (
                "console.log(`Generating an ed25519 key for ${host} now`);\n",
                "ed25519",
                Some(Text),
            ),
            (
                "const topics = ['ECDHE', 'TLS', 'DRAFT'];\n",
                "ECDHE",
                Some(Name),
            ),
            (
                "class Blowfish extends BlockCipher { name = 'Blowfish'; }\n",
                "'Blowfish'",
                Some(Use),
            ),
            ("const t = `${x25519Key}`;\n", "x25519Key", None),
        ];
        for &(src, needle, want) in cases {
            assert_eq!(js(src, needle), want, "{src}");
        }
    }

    #[test]
    fn go_strings() {
        use Role::*;
        let cases: &[(&str, &str, Option<Role>)] = &[
            (
                "var c = &ssh.Config{KeyExchanges: []string{\"curve25519-sha256\"}}",
                "curve25519",
                Some(Use),
            ),
            ("const alg = \"RS256\"", "\"RS256\"", Some(Use)),
            (
                "func curve() string { return \"prime256v1\" }",
                "prime256v1",
                Some(Use),
            ),
            ("func g() { if kex == \"x25519\" {} }", "x25519", Some(Use)),
            (
                "func g() { switch keyType { case \"ssh-ed25519\": } }",
                "ed25519",
                Some(Use),
            ),
            (
                "import \"golang.org/x/crypto/curve25519\"",
                "curve25519",
                Some(Use),
            ),
            (
                "func g() { exec.Command(\"ssh-keygen\", \"-t\", \"ed25519\") }",
                "ed25519",
                Some(Use),
            ),
            (
                "var re = regexp.MustCompile(\"x25519|ecdh\")",
                "x25519",
                Some(Text),
            ),
            (
                "func g() { log.Println(\"generating an ed25519 key for the host\") }",
                "ed25519",
                Some(Text),
            ),
            (
                "var topics = []string{\"ECDHE\", \"TLS\"}",
                "ECDHE",
                Some(Name),
            ),
        ];
        for &(src, needle, want) in cases {
            assert_eq!(go(src, needle), want, "{src}");
        }
    }
}
