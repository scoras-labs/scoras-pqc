// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Security or non-security use of a weak primitive, from the words on the
//! line. The largest source of noise for weak hashes is MD5 or SHA-1 used as
//! a checksum, ETag or cache key, which protects nothing.
//!
//! Order of the decision:
//! 1. `usedforsecurity=False` (or `usedForSecurity: false`): non-security,
//!    because the code says so;
//! 2. a word for a secret or a proof (password, token, signature, auth,
//!    ...): security, even when a non-security word is also present;
//! 3. a non-security word (checksum, etag, cache, fingerprint, dedup, id,
//!    ...) or the name of something a store keeps (`object_name`,
//!    `chunk_id`): non-security;
//! 4. a word for a check (`verify`): security. It comes after the
//!    non-security words because a checksum is checked too
//!    (`verify_checksum`);
//! 5. a digest cut short (`hexdigest()[:12]`) or reduced to a bucket
//!    (`int(..., 16) % 10`): non-security, because what is left is an
//!    identifier, not a digest;
//! 6. otherwise unknown.
//!
//! When the line says nothing, the name of the function it is in can
//! ([`classify_in`]): a hash computed in `cache_key()`, `fingerprint()` or
//! `blob_name()` is a non-security use. A function name never makes a use a
//! security one: a line without a security word stays unknown. It can undo
//! the weakest of the non-security readings, though: a digest cut short in
//! `session_token()` or `reset_code()` is a credential, not an identifier.
//! The name comes from the syntax tree where there is one, and from the
//! layout of the code everywhere else ([`super::enclosing`]).
//!
//! When neither says anything, the name of the file can
//! ([`file_names_the_use`]): `cache.py`, `Checksums.java`, `etag.go`. It
//! counts only inside a function whose name says nothing of its own
//! (`get`, `md5Hex`, `path_for`).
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

/// Words for a check. A checksum is checked too (`verify_checksum`), so
/// these count only when nothing on the line says checksum, cache or
/// identifier.
const CHECKS: &[&str] = &["verify", "verification"];

/// A credential by another name, in the name of a function: the code that
/// resets a password, an invitation, the key that activates an account.
const CREDENTIALS: &[&str] = &["reset", "invite", "invitation", "activation", "recovery"];

/// Words of the name of a function that say nothing about what a hash in it
/// is for.
const SAYS_NOTHING: &[&str] = &[
    "get",
    "set",
    "put",
    "add",
    "has",
    "is",
    "of",
    "for",
    "to",
    "from",
    "by",
    "with",
    "as",
    "make",
    "build",
    "compute",
    "calculate",
    "calc",
    "generate",
    "create",
    "new",
    "load",
    "save",
    "store",
    "read",
    "write",
    "fetch",
    "find",
    "lookup",
    "key",
    "path",
    "name",
    "file",
    "url",
    "uri",
    "hex",
    "hexdigest",
    "digest",
    "hash",
    "md5",
    "sha1",
    "sum",
    "string",
    "str",
    "bytes",
    "value",
    "data",
    "init",
    "main",
    "run",
    "call",
    "apply",
    "update",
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
    // The digest of a file: `md5_file`, `FileMd5`, `Digest::SHA1.file`.
    "filemd5",
    "md5file",
    "filesha1",
    "sha1file",
    "filedigest",
    // Says whether something changed.
    "changed",
    "unchanged",
    "modified",
    "revision",
    "revisions",
    // Spreads keys over places.
    "shard",
    "shards",
    "sharding",
    "bucket",
    "buckets",
    "partition",
    "partitions",
    "slot",
    "slots",
    // Names something: a picture, a remembered result, a file, a lock.
    "avatar",
    "gravatar",
    "memo",
    "memoize",
    "memoized",
    "filename",
    "tempname",
    "tmpname",
    "tempfile",
    "tmpfile",
    "lockname",
    "lockkey",
    "lockfile",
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
const NAME_OF: &[&str] = &["name", "id", "path", "address", "digest", "hash"];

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
    reading(line).0
}

/// The use that the line says, and whether only the cut of the digest says
/// so: the weakest of the non-security readings.
fn reading(line: &str) -> (Usage, bool) {
    static DECLARED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)used_?for_?security\s*[:=]\s*false\b").expect("valid pattern")
    });
    if DECLARED.is_match(line) {
        return (Usage::NonSecurity, false);
    }
    let w = words(line);
    let any = |list: &[&str]| w.iter().any(|x| list.contains(&x.as_str()));
    if any(SECURITY) {
        return (Usage::Security, false);
    }
    if checksum(&w) || names_stored(&w) || naming(line) {
        return (Usage::NonSecurity, false);
    }
    if any(CHECKS) {
        return (Usage::Security, false);
    }
    if NOT_A_DIGEST.is_match(line) {
        return (Usage::NonSecurity, true);
    }
    (Usage::Unknown, false)
}

/// Whether the words say a secret, a proof or a credential.
fn secret(w: &[String]) -> bool {
    w.iter()
        .any(|x| SECURITY.contains(&x.as_str()) || CREDENTIALS.contains(&x.as_str()))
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
    let (usage, cut) = reading(line);
    let Some(name) = function else {
        return usage;
    };
    let w = words(name);
    match usage {
        Usage::Unknown if (checksum(&w) || names_stored(&w)) && !secret(&w) => Usage::NonSecurity,
        // A digest cut short is an identifier, unless the function makes
        // a credential with it.
        Usage::NonSecurity if cut && secret(&w) => Usage::Unknown,
        usage => usage,
    }
}

/// Whether the name of a file says that the hashes in it are checksums,
/// keys of a cache or names of what a store keeps: `cache.py`,
/// `Checksums.java`, `etag.go`, `image_cache.rb`.
pub(crate) fn file_names_the_use(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let stem = name.split('.').next().unwrap_or(name);
    let w = words(stem);
    (checksum(&w) || names_stored(&w)) && !secret(&w)
}

/// Whether the name of a function says nothing about what a hash in it is
/// for (`get`, `md5Hex`, `path_for`), so that the name of the file may.
pub(crate) fn says_nothing(function: &str) -> bool {
    words(function).iter().all(|w| {
        // `md5Hex` is one word (`md5hex`): no capital follows a digit.
        let rest = ["md5", "sha1"]
            .iter()
            .find_map(|algorithm| w.strip_prefix(algorithm))
            .unwrap_or(w);
        rest.is_empty() || SAYS_NOTHING.contains(&rest) || rest.chars().all(|c| c.is_ascii_digit())
    })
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
        // What the hash is for, by more names.
        for name in [
            "has_changed",
            "revisionOf",
            "avatar_url",
            "bucketFor",
            "slot_of",
            "shard_of",
            "memo_key",
            "tempName",
            "lock_name",
            "fileName",
            "FileMd5",
            "asset_digest",
            "verify_checksum",
        ] {
            assert_eq!(classify_in(line, Some(name)), NonSecurity, "{name}");
        }
        for name in [
            "verify_signature_checksum",
            "reset_cache_key",
            "link_code",
            "md5Hex",
        ] {
            assert_eq!(classify_in(line, Some(name)), Unknown, "{name}");
        }
    }

    /// A checksum is checked too: `verify` says security only when nothing
    /// says checksum.
    #[test]
    fn a_check_of_a_checksum_is_not_a_proof() {
        use Usage::*;
        assert_eq!(classify("ok = verify(md5(body), expected)"), Security);
        assert_eq!(
            classify("verify_checksum(md5(body), expected)"),
            NonSecurity
        );
        assert_eq!(
            classify("if etag != md5(body): verification_failed()"),
            NonSecurity
        );
        assert_eq!(classify("verify_signature(md5(body), checksum)"), Security);
        assert_eq!(classify("return md5_file($path);"), NonSecurity);
        assert_eq!(classify("Digest::SHA1.file(path).hexdigest"), NonSecurity);
    }

    /// A digest cut short is an identifier, unless the function makes a
    /// credential with it.
    #[test]
    fn a_short_digest_in_a_function_that_makes_a_credential() {
        use Usage::*;
        let line = "return hashlib.sha1(raw.encode()).hexdigest()[:8]";
        assert_eq!(classify_in(line, Some("short_name")), NonSecurity);
        assert_eq!(classify_in(line, None), NonSecurity);
        for name in [
            "reset_code",
            "session_token",
            "inviteCode",
            "activation_key",
        ] {
            assert_eq!(classify_in(line, Some(name)), Unknown, "{name}");
        }
        // What the line says with a word stays.
        let named = "etag = hashlib.sha1(raw.encode()).hexdigest()[:8]";
        assert_eq!(classify_in(named, Some("session_token")), NonSecurity);
    }

    #[test]
    fn the_file_names_the_use() {
        for rel in [
            "library/cache.py",
            "lib/library/cache_store.rb",
            "src/main/java/org/example/Checksums.java",
            "Sources/Library/ImageCache.swift",
            "go/etag.go",
            "src/dedup.rs",
            "src/content_hash.test.ts",
        ] {
            assert!(file_names_the_use(rel), "{rel}");
        }
        for rel in [
            "library/storage.py",
            "src/session_cache.py",
            "src/accounts.ts",
            "auth/token_cache.go",
        ] {
            assert!(!file_names_the_use(rel), "{rel}");
        }
        for name in [
            "get", "path_for", "md5Hex", "__init__", "make_key", "sha1_hex",
        ] {
            assert!(says_nothing(name), "{name}");
        }
        for name in ["link_code", "invalidate_user", "sign", "login"] {
            assert!(!says_nothing(name), "{name}");
        }
    }
}
