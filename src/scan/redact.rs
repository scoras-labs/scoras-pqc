// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Secret redaction. Reports show where a secret is, not its value.
//!
//! Two layers. A value that a rule recognizes as a secret is dropped with
//! everything after it ([`redact`]). In the text that is kept, a quoted value
//! that looks like a password or a generated key is hidden too, even when no
//! rule says what it is ([`hide_unnamed`]): the line of an RSA call can hold a
//! password that nothing on the line names. The second layer goes by the look
//! of the value, so it can miss one (a password that is a plain word, a value
//! with no quotes).

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use super::rules::{is_location, letter_digit_changes, stands_in};

/// Placeholder written instead of a secret.
pub const REDACTED: &str = "[REDACTED]";

/// Maximum characters of evidence kept for a non-secret line.
pub const MAX_EVIDENCE_CHARS: usize = 160;

/// Maximum characters kept before a redacted value (the variable name).
const MAX_PREFIX_CHARS: usize = 60;

/// Redact a line that contains a secret.
///
/// `start..end` is the byte range matched by the detecting rule. The output
/// keeps at most the text up to the first `=` or `:` inside the match (the
/// variable or key name), or the text before the match when it holds no
/// delimiter, and replaces everything after it with [`REDACTED`]. Because
/// the kept prefix always ends before the secret value begins, the value can
/// never appear in the output. The prefix goes through [`hide_unnamed`].
pub fn redact(line: &str, start: usize, end: usize) -> String {
    let start = start.min(line.len());
    let end = end.clamp(start, line.len());
    let cut = line[start..end]
        .find(['=', ':'])
        .map(|i| start + i + 1)
        .unwrap_or(start);
    let prefix = hide_unnamed(&line[..cut]);
    let prefix = prefix.trim();
    let prefix = prefix.trim_end_matches(['"', '\'', '`', '(', '[', '{', ' ']);
    if prefix.is_empty() {
        return REDACTED.to_string();
    }
    let prefix: String = if prefix.chars().count() > MAX_PREFIX_CHARS {
        let tail: String = prefix
            .chars()
            .rev()
            .take(MAX_PREFIX_CHARS)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("…{tail}")
    } else {
        prefix.to_string()
    };
    format!("{prefix} {REDACTED}")
}

/// Shortest quoted value that [`hide_unnamed`] looks at.
const MIN_UNNAMED_CHARS: usize = 8;

/// Names of algorithms, protocols and encodings that have digits, and the
/// digits of an alphabet: none of them makes a value look generated.
static TECHNICAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:x|ed|curve)(?:25519|448)|(?:prime|sec[pt]|nist[pbk]|brainpoolp|wtls)\d+(?:[a-z]+\d*)?|p-?(?:192|224|256|384|521)",
        r"|ml[_-]?(?:kem|dsa)[_-]?\d*|slh[_-]?dsa|shake[_-]?\d+[sf]?|sntrup\d*|kyber\d*|dilithium\d*|falcon[_-]?\d*",
        r"|sha[_-]?\d*(?:[_/-]\d+)?|md[2456]|rc[245]|(?:ripe)?md[_-]?160|blake\d[a-z]?|(?:3|triple)?des\d?|ede3",
        r"|(?:aes|aria|camellia|chacha|salsa|poly|rsa|dsa|ecdsa|hmac|pbkdf|bcrypt|argon)(?:[_-]?\d+[a-z]?)?",
        r"|(?:tls|ssl)[_-]?v?\d*(?:[._-]\d)?|(?:cbc|gcm|ccm|ctr|cfb|ofb|ecb|siv)[_-]?\d*",
        r"|pkcs[_#-]?\d*(?:[_-]?v\d(?:[._]?\d)?)?|asn1|mgf[_-]?\d*|x\.?509|(?:group|modp|ffdhe)[_-]?\d+|(?:hs|rs|es|ps)(?:256|384|512)k?",
        r"|utf[_-]?\d+|iso[_-]?\d+(?:-\d+)?|base\d+|latin\d|http[_/-]?\d|20\d\d-\d\d(?:-\d\d)?|0123456789",
    ))
    .expect("a valid pattern")
});

/// True for a value that has nothing of a path but its first character: a
/// password can start with `~`, and a key in Base64 with `/`.
fn starts_like_a_path_only(value: &str) -> bool {
    value
        .strip_prefix(['~', '/'])
        .is_some_and(|rest| !rest.contains('/') && !is_location(rest))
}

/// True for a value that looks like a password or a generated key: no
/// spaces, letters and digits, and either several changes between the two or
/// three kinds of character. A placeholder, a path, an address and the name
/// of an algorithm are not one.
fn looks_secret(value: &str) -> bool {
    if value.chars().count() < MIN_UNNAMED_CHARS
        || value.contains(char::is_whitespace)
        || value.contains(['$', '{', '}', '<', '>', '(', ')'])
        || stands_in(value)
        || (is_location(value) && !starts_like_a_path_only(value))
    {
        return false;
    }
    let rest = TECHNICAL.replace_all(value, "");
    let has = |f: fn(char) -> bool| rest.contains(f);
    let digit = has(|c| c.is_ascii_digit());
    if !digit || !has(char::is_alphabetic) {
        return false;
    }
    let kinds = [
        digit,
        has(char::is_lowercase),
        has(char::is_uppercase),
        has(|c| c.is_ascii_punctuation() && !"-_./:,+=@\\".contains(c)),
    ];
    letter_digit_changes(&rest) >= 3 || kinds.into_iter().filter(|k| *k).count() >= 3
}

/// The line with [`REDACTED`] in place of every quoted value that
/// [`looks_secret`].
pub fn hide_unnamed(line: &str) -> Cow<'_, str> {
    let b = line.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    let mut i = 0;
    while i < b.len() {
        if !matches!(b[i], b'"' | b'\'' | b'`') {
            i += 1;
            continue;
        }
        // The closing quote, past the escaped ones. Quotes are ASCII, so the
        // offsets are on character boundaries.
        let mut end = i + 1;
        while end < b.len() && b[end] != b[i] {
            end += if b[end] == b'\\' { 2 } else { 1 };
        }
        if end >= b.len() {
            i += 1;
            continue;
        }
        let value = &line[i + 1..end];
        if looks_secret(value) {
            out.push_str(&line[copied..=i]);
            out.push_str(REDACTED);
            copied = end;
            i = end + 1;
        } else {
            // The next quote may open a value too, whatever this one was: an
            // apostrophe, or the quote of a string that holds code.
            i += 1;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(line);
    }
    out.push_str(&line[copied..]);
    Cow::Owned(out)
}

/// Evidence for a line in which no rule finds a secret: trimmed and
/// truncated, after [`hide_unnamed`].
pub fn snippet(line: &str) -> String {
    let line = hide_unnamed(line);
    let t = line.trim();
    if t.chars().count() > MAX_EVIDENCE_CHARS {
        let mut s: String = t.chars().take(MAX_EVIDENCE_CHARS).collect();
        s.push('…');
        s
    } else {
        t.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::rules::LINE_RULES;

    /// Redact exactly as the scanner does: span of the earliest secret match.
    fn red(line: &str) -> String {
        let (s, e) = LINE_RULES
            .iter()
            .filter(|r| r.redact)
            .filter_map(|r| r.secret_span(line))
            .min()
            .expect("line should contain a secret");
        redact(line, s, e)
    }

    #[test]
    fn keeps_name_hides_value() {
        let out = red(r#"API_KEY = "abcd1234abcd1234""#);
        assert_eq!(out, "API_KEY = [REDACTED]");
    }

    #[test]
    fn json_key() {
        let out = red(r#"    "token": "zzzzq81JmVb20pLx7Rk4TsW","#);
        assert_eq!(out, r#""token": [REDACTED]"#);
    }

    #[test]
    fn value_first_is_fully_redacted() {
        // The secret comes before any delimiter: nothing may be kept.
        let out = red("AKIAZ2SCORASFIXTURE0: leaked");
        assert_eq!(out, REDACTED);
    }

    #[test]
    fn prefix_before_match_is_kept() {
        let out = red("aws_access_key_id = AKIAZ2SCORASFIXTURE0");
        assert_eq!(out, "aws_access_key_id = [REDACTED]");
    }

    #[test]
    fn default_value_is_hidden_from_its_start() {
        // An `=` or a `:` inside the value must not move the cut into it.
        let out = red(r#"SECRET = os.environ.get("JWT_SECRET", "ab=cd:q81JmVb20pLx")"#);
        assert_eq!(out, r#"SECRET = os.environ.get("JWT_SECRET", [REDACTED]"#);
        let out = red(r#"const s = process.env.JWT_SECRET || "a=b:q81JmVb20pLx";"#);
        assert_eq!(out, "const s = process.env.JWT_SECRET || [REDACTED]");
    }

    #[test]
    fn password_in_a_url_is_hidden() {
        let out = red("DATABASE_URL: postgres://app:pg-2Xc5=Vb8N:f4Ht6Zk3@db:5432/app");
        assert_eq!(out, "DATABASE_URL: postgres://app: [REDACTED]");
        assert!(!out.contains("pg-2"));
    }

    #[test]
    fn value_with_no_quotes_is_hidden() {
        let out = red("spring.datasource.password=ld=3Js5:Kq7Zt2Lm9");
        assert_eq!(out, "spring.datasource.password= [REDACTED]");
        let out = red("      - POSTGRES_PASSWORD=q81JmVb20pLx");
        assert_eq!(out, "- POSTGRES_PASSWORD= [REDACTED]");
    }

    #[test]
    fn pem_header_alone() {
        assert_eq!(red("-----BEGIN PRIVATE KEY-----"), REDACTED);
    }

    #[test]
    fn hex_key_keeps_name() {
        let out = red(r#"let key: &str = "00112233445566778899aabbccddeeff";"#);
        assert_eq!(out, "let key: [REDACTED]");
    }

    #[test]
    fn long_prefix_is_truncated() {
        let line = format!("{} password = \"secretsecretsecret\"", "x".repeat(200));
        let out = red(&line);
        assert!(out.starts_with('…'));
        assert!(out.ends_with(REDACTED));
        assert!(!out.contains("secretsecret"));
    }

    #[test]
    fn multibyte_is_safe() {
        let out = red("senha = 'çãõçãõçãõçãõ'");
        assert_eq!(out, "senha = [REDACTED]");
    }

    #[test]
    fn out_of_range_span_is_clamped() {
        assert_eq!(redact("abc", 10, 20), "abc [REDACTED]");
        assert_eq!(redact("", 0, 5), REDACTED);
    }

    #[test]
    fn a_value_that_nothing_names_is_hidden() {
        for (line, hidden) in [
            (
                r#"conn = login("svc", "Zq9-made-up-value-71"); k = rsa.generate_private_key(65537, 2048)"#,
                "Zq9-made",
            ),
            ("connect('svc', 'h7Kd2Lm9Qx4T'); md5(x)", "h7Kd2"),
            ("run(`x9!made-up`, createHash('md5'))", "x9!made"),
            (
                r#"sh('login --with "Tr0ub4dor-made-up" && md5sum f')"#,
                "Tr0ub",
            ),
            (r#"f("a\"b", "k3Jx82LmQp"); md5(x)"#, "k3Jx"),
            ("f('senhã-9Kd2', md5(x))", "9Kd2"),
            ("it's login('Zq9-made-up-71') md5", "Zq9"),
            ("x = 'a' + b['c'], 'h7Kd2Lm9Qx4T', md5", "h7Kd2"),
            (r#"md5("don't", 'Zq9-made-up-71')"#, "Zq9"),
            ("md5(x); login('~1V9rMR-dyC5ks')", "1V9r"),
            ("md5(x); login('/9kQ2xLm7Rt4')", "9kQ2"),
        ] {
            let out = snippet(line);
            assert!(!out.contains(hidden), "{out}");
            assert!(out.contains(REDACTED), "{out}");
        }
        let out = snippet(r#"login("svc", "Zq9-made-up-value-71"); rsa.generate_private_key()"#);
        assert_eq!(
            out,
            r#"login("svc", "[REDACTED]"); rsa.generate_private_key()"#
        );
    }

    #[test]
    fn a_value_before_a_named_secret_is_hidden() {
        let out = red(r#"login("Zq9-made-up-value-71", password="abcd1234abcd1234")"#);
        assert!(!out.contains("Zq9") && !out.contains("abcd1234"), "{out}");
        assert!(out.contains("password="), "{out}");
    }

    #[test]
    fn names_of_algorithms_and_plain_values_stay() {
        for line in [
            r#"ctx.set_ecdh_curve("prime256v1")"#,
            r#"c.set_groups("X25519MLKEM768:X25519:secp384r1")"#,
            r#"Signature.getInstance("SHA256withECDSA")"#,
            r#"Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")"#,
            r#"ciphers = "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!RC4""#,
            r#"kex = ["curve25519-sha256", "diffie-hellman-group14-sha256"]"#,
            r#"kex = ["mlkem768x25519-sha256", "ecdh-sha2-nistp256"]"#,
            r#"m.setEnabledProtocols("TLSv1.1", "TLSv1_method")"#,
            r#"jwt.encode(p, key, algorithm="RS256")"#,
            r#"subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, key, data)"#,
            r#"slh.sign(msg, "SLH-DSA-SHAKE-128s")"#,
            r#"ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04""#,
            r#"GODEBUG: "tlsmlkem=0,http2debug=0""#,
            r#"createDecipheriv("des-ede3-cbc", key, iv)"#,
            r#"boto3.client("kms", region_name="us-east-1")"#,
            r#"random.choice("abcdef0123456789")"#,
            r#"open("/etc/ssl/k3Jx82LmQp.pem")"#,
            r#"open("~/.config/App2Data9x")"#,
            r#"token = os.environ["APP_2_TOKEN"]"#,
            "it's md5, isn't it",
        ] {
            assert_eq!(snippet(line), line);
        }
    }

    #[test]
    fn unbalanced_and_escaped_quotes_are_safe() {
        for line in ["\"", "'\\", "\"a\\\"", "`çã'\"", "\"é\\"] {
            let _ = snippet(line);
        }
    }

    #[test]
    fn snippet_truncates() {
        let long = "a".repeat(500);
        let s = snippet(&long);
        assert_eq!(s.chars().count(), MAX_EVIDENCE_CHARS + 1);
    }
}
