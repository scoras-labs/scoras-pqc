// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Secret redaction. Reports show where a secret is, never its value.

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
/// never appear in the output.
pub fn redact(line: &str, start: usize, end: usize) -> String {
    let start = start.min(line.len());
    let end = end.clamp(start, line.len());
    let cut = line[start..end]
        .find(['=', ':'])
        .map(|i| start + i + 1)
        .unwrap_or(start);
    let prefix = line[..cut].trim();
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

/// Evidence for a line with no secret: trimmed and truncated.
pub fn snippet(line: &str) -> String {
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
            .filter_map(|r| r.re.find(line))
            .map(|m| (m.start(), m.end()))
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
    fn snippet_truncates() {
        let long = "a".repeat(500);
        let s = snippet(&long);
        assert_eq!(s.chars().count(), MAX_EVIDENCE_CHARS + 1);
    }
}
