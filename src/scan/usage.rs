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
//! 3. a non-security word (checksum, etag, cache, fingerprint, dedup, ...):
//!    non-security;
//! 4. otherwise unknown.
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
    "contenthash",
    "contentmd5",
    "filehash",
];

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
    let pairs = w.windows(2).map(|p| format!("{}{}", p[0], p[1]));
    if w.iter()
        .cloned()
        .chain(pairs)
        .any(|x| NON_SECURITY.contains(&x.as_str()))
    {
        return Usage::NonSecurity;
    }
    Usage::Unknown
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
        ];
        for (line, want) in cases {
            assert_eq!(classify(line), want, "{line}");
        }
    }
}
