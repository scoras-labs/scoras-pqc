// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Security or non-security use of a weak primitive, from the words on the
//! line. The largest source of noise for weak hashes is MD5 or SHA-1 used as
//! a checksum, ETag or cache key, which protects nothing.
//!
//! Order of the decision:
//! 1. `usedforsecurity=False` (or `usedForSecurity: false`): non-security,
//!    because the code says so;
//! 2. a security word (password, token, signature, verify, auth, ...):
//!    security, even when a non-security word is also present;
//! 3. a non-security word (checksum, etag, cache, fingerprint, dedup, id,
//!    ...) or the name of something a store keeps (`object_name`,
//!    `chunk_id`): non-security;
//! 4. a digest cut short (`hexdigest()[:12]`) or reduced to a bucket
//!    (`int(..., 16) % 10`): non-security, because what is left is an
//!    identifier, not a digest;
//! 5. otherwise unknown.
//!
//! When the line says nothing, the name of the function it is in can
//! ([`classify_in`]): a hash computed in `cache_key()`, `fingerprint()` or
//! `blob_name()` is a non-security use. A function name never makes a use a security one: a
//! line without a security word stays unknown. The name comes from the
//! syntax tree where there is one, and from the layout of the code
//! everywhere else ([`super::enclosing`]).
//!
//! Words are compared after splitting identifiers at `_`, `-`, `.` and
//! camelCase boundaries, so `fileChecksum` and `file_checksum` both contain
//! `checksum`, while `assignee` does not contain `sign`.

use std::sync::LazyLock;

use regex::Regex;

use crate::model::Usage;

const SECURITY: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "token",
    "secret",
    "signature",
    "sign",
    "signed",
    "signing",
    "verify",
    "verification",
    "auth",
    "authenticate",
    "authentication",
    "authorization",
    "credential",
    "credentials",
    "login",
    "session",
    "salt",
    "nonce",
    "otp",
    "cert",
    "certificate",
    "cnonce",
    "csrf",
    "xsrf",
];

/// Single words, and two-word phrases written as one (`contenthash` for
/// `content_hash`, `contentmd5` for `Content-MD5`).
const NON_SECURITY: &[&str] = &[
    "checksum",
    "checksums",
    "etag",
    "etags",
    "cache",
    "cached",
    "caching",
    "cachekey",
    "fingerprint",
    "dedup",
    "dedupe",
    "deduplicate",
    "deduplication",
    "duplicate",
    "duplicates",
    "contenthash",
    "contentmd5",
    "filehash",
];

/// The checksum commands, named after what they print. They count as one
/// word only: `md5.Sum(data)` in Go is a call, not the command.
const COMMANDS: &[&str] = &["md5sum", "sha1sum", "shasum", "cksum"];

/// A hash that names something: an identifier, not a protection. These
/// count on the line of the hash, not in the name of the function around
/// it, where they say too little (`get_user_id`).
const NAMING: &[&str] = &["id", "ids", "uid", "uuid", "guid", "slug"];

/// What a store keeps. With one of [`NAME_OF`] right after it, the two
/// words say that the hash is the name of the content: `blob_name`,
/// `ObjectName`, `chunk_id`, `content_address`, and `object_key` for the
/// key of an object in a bucket. Either word alone says too little
/// (`get_user_id`, `display_name`).
const STORED: &[&str] = &["object", "blob", "chunk", "content", "asset", "artifact"];

/// What a stored thing is found by.
const NAME_OF: &[&str] = &["name", "id", "path", "address"];

/// Whether the words say the name of something a store keeps.
fn names_stored(w: &[String]) -> bool {
    w.windows(2).any(|p| {
        let (thing, kind) = (p[0].as_str(), p[1].as_str());
        STORED.contains(&thing) && (NAME_OF.contains(&kind) || (thing, kind) == ("object", "key"))
    })
}

/// `id_sha1`, `id-md5`: the name of an object identifier of the algorithm
/// itself, which says nothing about what the hash is for.
static OBJECT_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bid[_-]([a-z])").expect("valid pattern"));

/// Whether the line says the hash names something.
fn naming(line: &str) -> bool {
    words(&OBJECT_IDENTIFIER.replace_all(line, "$1"))
        .iter()
        .any(|x| NAMING.contains(&x.as_str()))
}

/// A digest cut to at most 16 characters, or reduced modulo a number: what
/// is left identifies or distributes, it does not protect.
static NOT_A_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?:hexdigest\(\)|digest\(\s*["']hex["']\s*\))\s*"#,
        r"(?:\[\s*(?:0\s*)?:\s*(?:[1-9]|1[0-6])\s*\]|\.(?:slice|substring|substr)\(\s*0\s*,\s*(?:[1-9]|1[0-6])\s*\))",
        r"|\bint\([^\n]*hexdigest\(\)\s*,\s*16\s*\)\s*%",
    ))
    .expect("valid pattern")
});

/// Lowercase words of a line: identifiers split at non-alphanumerics and
/// camelCase boundaries (`ETagValue` gives `etag`, `value`).
pub(crate) fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for ident in line
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        let ch: Vec<char> = ident.chars().collect();
        let mut start = 0;
        for i in 1..ch.len() {
            let (prev, cur) = (ch[i - 1], ch[i]);
            let next_lower = ch.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            // fooBar | FOOBar (split before the last capital of a run)
            let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                || (prev.is_ascii_uppercase() && cur.is_ascii_uppercase() && next_lower);
            if boundary {
                out.push(ch[start..i].iter().collect::<String>().to_ascii_lowercase());
                start = i;
            }
        }
        out.push(ch[start..].iter().collect::<String>().to_ascii_lowercase());
    }
    out
}

/// Classify the use of the primitive on `line`.
pub fn classify(line: &str) -> Usage {
    static DECLARED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)used_?for_?security\s*[:=]\s*false\b").expect("valid pattern")
    });
    if DECLARED.is_match(line) {
        return Usage::NonSecurity;
    }
    let w = words(line);
    if w.iter().any(|x| SECURITY.contains(&x.as_str())) {
        return Usage::Security;
    }
    if checksum(&w) || names_stored(&w) || naming(line) || NOT_A_DIGEST.is_match(line) {
        return Usage::NonSecurity;
    }
    Usage::Unknown
}

/// Whether the words say checksum, cache key, fingerprint and the like.
fn checksum(w: &[String]) -> bool {
    let pairs = w.windows(2).map(|p| format!("{}{}", p[0], p[1]));
    w.iter().any(|x| COMMANDS.contains(&x.as_str()))
        || w.iter()
            .cloned()
            .chain(pairs)
            .any(|x| NON_SECURITY.contains(&x.as_str()))
}

/// Classify the use of the primitive on `line`, inside the function named
/// `function`. The name counts only when the line says nothing, and only
/// towards a non-security use.
pub fn classify_in(line: &str, function: Option<&str>) -> Usage {
    let named = |name: &str| {
        let w = words(name);
        (checksum(&w) || names_stored(&w)) && !w.iter().any(|x| SECURITY.contains(&x.as_str()))
    };
    match (classify(line), function) {
        (Usage::Unknown, Some(name)) if named(name) => Usage::NonSecurity,
        (usage, _) => usage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_identifiers() {
        assert_eq!(
            words("fileChecksum = XMLHttpRequest(x)"),
            ["file", "checksum", "xml", "http", "request", "x"]
        );
        assert_eq!(words("cache_key-v2"), ["cache", "key", "v2"]);
    }

    #[test]
    fn classifies_lines() {
        use Usage::*;
        let cases = [
            ("h = hashlib.md5(data, usedforsecurity=False)", NonSecurity),
            (
                "crypto.createHash('md5', { usedForSecurity: false })",
                NonSecurity,
            ),
            ("etag = md5(body)", NonSecurity),
            // Split as "e", "tag"; the two-word check joins them again.
            ("ETagValue = md5(body)", NonSecurity),
            ("file_checksum = md5(blob)", NonSecurity),
            ("key = cache_key(hashlib.md5(url).hexdigest())", NonSecurity),
            ("headers['Content-MD5'] = b64(md5(body))", NonSecurity),
            ("content_hash := sha1.Sum(data)", NonSecurity),
            ("seen = dedup(md5(row))", NonSecurity),
            ("if (duplicates.has(md5(row))) return;", NonSecurity),
            // The checksum commands, and not a call that reads like one.
            ("md5sum -c release.tar.gz.md5", NonSecurity),
            ("sha1sum \"$file\" > \"$file.sha1\"", NonSecurity),
            ("sum := md5.Sum(body)", Unknown),
            ("echo -n \"$PASSWORD\" | md5sum", Security),
            ("h = hashlib.md5(password.encode()).hexdigest()", Security),
            ("sig = sign(sha1(msg))", Security),
            ("if md5(token) == stored:", Security),
            ("authToken = DigestUtils.sha1Hex(raw)", Security),
            // A security word wins over a non-security one.
            ("token_cache[md5(token)] = user", Security),
            // An explicit declaration wins over everything.
            (
                "pwd = hashlib.md5(pwd_file, usedforsecurity=False)",
                NonSecurity,
            ),
            ("digest = hashlib.sha1(data).hexdigest()", Unknown),
            (
                "MessageDigest md = MessageDigest.getInstance(\"MD5\");",
                Unknown,
            ),
            // Substrings of other words do not count.
            ("assignee = md5(name)", Unknown),
            ("cacheless = sha1(x)", Unknown),
            // A hash that names something.
            (
                "doc_id = hashlib.sha1(text.encode()).hexdigest()",
                NonSecurity,
            ),
            ("const slug = md5(title)", NonSecurity),
            ("session_id = md5(seed)", Security),
            ("link = '--build-id=sha1'", NonSecurity),
            // The name of something a store keeps.
            (
                "object_name = hashlib.sha1(header + blob).hexdigest()",
                NonSecurity,
            ),
            ("const chunkId = md5(chunk)", NonSecurity),
            ("display_name = md5(raw)", Unknown),
            ("blob = sha1(data)", Unknown),
            ("object_name = sha1(token)", Security),
            // The object identifier of the algorithm is not a thing it names.
            ("info['digestAlgorithm']['algorithm'] = id_sha1", Unknown),
            ("digest_algorithm = lookup('id-md5')", Unknown),
            // A digest cut short, or reduced to a bucket.
            ("h = hashlib.sha1(text).hexdigest()[:12]", NonSecurity),
            ("h = hashlib.sha1(text).hexdigest()[0:8]", NonSecurity),
            (
                "const h = createHash('sha1').update(s).digest('hex').slice(0, 10)",
                NonSecurity,
            ),
            (
                "held = int(hashlib.sha1(row).hexdigest(), 16) % 5 == 0",
                NonSecurity,
            ),
            ("h = hashlib.sha1(text).hexdigest()[:32]", Unknown),
            ("cnonce = hashlib.sha1(seed).hexdigest()[:16]", Security),
            ("h = hashlib.sha1(text).hexdigest()[8:]", Unknown),
        ];
        for (line, want) in cases {
            assert_eq!(classify(line), want, "{line}");
        }
    }

    #[test]
    fn the_function_names_the_use() {
        use Usage::*;
        let line = "return hashlib.sha1(raw.encode()).hexdigest()";
        assert_eq!(classify_in(line, Some("cache_key")), NonSecurity);
        assert_eq!(classify_in(line, Some("_fingerprint")), NonSecurity);
        assert_eq!(classify_in(line, Some("contentHash")), NonSecurity);
        // The name of something a store keeps.
        assert_eq!(classify_in(line, Some("blob_name")), NonSecurity);
        assert_eq!(classify_in(line, Some("ObjectName")), NonSecurity);
        assert_eq!(classify_in(line, Some("object_key")), NonSecurity);
        assert_eq!(classify_in(line, Some("contentAddress")), NonSecurity);
        assert_eq!(classify_in(line, Some("content_key")), Unknown);
        assert_eq!(classify_in(line, Some("display_name")), Unknown);
        assert_eq!(classify_in(line, Some("session_object_name")), Unknown);
        assert_eq!(classify_in(line, Some("build")), Unknown);
        assert_eq!(classify_in(line, Some("get_user_id")), Unknown);
        assert_eq!(classify_in(line, Some("session_cache_key")), Unknown);
        assert_eq!(classify_in(line, None), Unknown);
        // A function name does not make a use a security one, and does not
        // undo what the line says.
        assert_eq!(classify_in(line, Some("sign_request")), Unknown);
        assert_eq!(
            classify_in("return md5(password).hexdigest()", Some("cache_key")),
            Security
        );
    }
}
