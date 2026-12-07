// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! PEM blocks (RFC 7468), wherever they sit: a `.pem` file, an indented
//! YAML value, a string literal with escaped line breaks, or lines of a
//! string concatenation.

use data_encoding::BASE64;

/// One `-----BEGIN label-----` ... `-----END label-----` block.
#[derive(Debug)]
pub(super) struct Block<'a> {
    pub label: &'a str,
    /// 1-based line of the `BEGIN` marker.
    pub line: usize,
    /// 1-based line of the `END` marker.
    pub end_line: usize,
    /// The body, decoded; `None` when it is not valid base64.
    pub der: Option<Vec<u8>>,
    /// An RFC 1421 header marks the body as encrypted
    /// (`Proc-Type: 4,ENCRYPTED`).
    pub encrypted: bool,
}

const BEGIN: &str = "-----BEGIN ";
const DASHES: &str = "-----";
/// Labels longer than this are not PEM labels.
const MAX_LABEL: usize = 64;

fn newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}

/// Every block of `text`, in order.
pub(super) fn blocks(text: &str) -> Vec<Block<'_>> {
    let mut out = Vec::new();
    let mut from = 0;
    let (mut line, mut counted) = (1, 0);
    while let Some(i) = text[from..].find(BEGIN) {
        let start = from + i;
        let label_start = start + BEGIN.len();
        let Some(len) = text[label_start..].find(DASHES) else {
            break;
        };
        let label = &text[label_start..label_start + len];
        let valid = !label.is_empty()
            && len <= MAX_LABEL
            && label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ');
        let body_start = label_start + len + DASHES.len();
        if !valid {
            from = label_start;
            continue;
        }
        let end_marker = format!("-----END {label}-----");
        let Some(j) = text[body_start..].find(&end_marker) else {
            from = body_start;
            continue;
        };
        let body_end = body_start + j;
        line += newlines(&text[counted..start]);
        counted = start;
        let (der, encrypted) = decode_body(&text[body_start..body_end]);
        out.push(Block {
            label,
            line,
            end_line: line + newlines(&text[start..body_end]),
            der,
            encrypted,
        });
        from = body_end + end_marker.len();
    }
    out
}

fn is_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// The longest run of base64 characters in a line: the payload without the
/// quotes, indentation, escapes or concatenation around it. A run with no
/// letter or digit (the `+` of a concatenation) is not payload.
fn payload(line: &str) -> &str {
    let bytes = line.as_bytes();
    let (mut best, mut start) = (0..0, None);
    for i in 0..=bytes.len() {
        match (bytes.get(i).is_some_and(|&b| is_base64(b)), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s > best.len() && bytes[s..i].iter().any(u8::is_ascii_alphanumeric) {
                    best = s..i;
                }
                start = None;
            }
            _ => {}
        }
    }
    &line[best]
}

fn decode_body(body: &str) -> (Option<Vec<u8>>, bool) {
    // Line breaks written as escapes in a string literal.
    let body = body.replace("\\r", "").replace("\\n", "\n");
    let mut b64 = String::new();
    let mut encrypted = false;
    for line in body.lines() {
        let bare = line.trim_start_matches([' ', '\t', '"', '\'', '`']);
        if bare.starts_with("Proc-Type:") {
            encrypted |= bare.contains("ENCRYPTED");
            continue;
        }
        if bare.starts_with("DEK-Info:") {
            continue;
        }
        b64.push_str(payload(line));
    }
    let der = BASE64.decode(b64.as_bytes()).ok().filter(|d| !d.is_empty());
    (der, encrypted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_block() {
        let text = "intro\n-----BEGIN PUBLIC KEY-----\nAAEC\nAwQ=\n-----END PUBLIC KEY-----\n";
        let b = blocks(text);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].label, b[0].line, b[0].end_line), ("PUBLIC KEY", 2, 5));
        assert_eq!(b[0].der.as_deref(), Some(&[0, 1, 2, 3, 4][..]));
        assert!(!b[0].encrypted);
    }

    #[test]
    fn blocks_in_code_and_configuration() {
        let escaped = "const PEM = \"-----BEGIN CERTIFICATE-----\\nAAEC\\nAwQ=\\n-----END CERTIFICATE-----\\n\";";
        let b = blocks(escaped);
        assert_eq!((b[0].line, b[0].end_line), (1, 1));
        assert_eq!(b[0].der.as_deref(), Some(&[0, 1, 2, 3, 4][..]));

        let concatenated = "String pem =\n  \"-----BEGIN CERTIFICATE-----\\n\" +\n  \"AAEC\\n\" +\n  \"AwQ=\\n\" +\n  \"-----END CERTIFICATE-----\";\n";
        assert_eq!(
            blocks(concatenated)[0].der.as_deref(),
            Some(&[0, 1, 2, 3, 4][..])
        );

        let yaml = "tls:\n  ca: |\n    -----BEGIN CERTIFICATE-----\n    AAEC\n    AwQ=\n    -----END CERTIFICATE-----\n";
        let b = blocks(yaml);
        assert_eq!((b[0].line, b[0].end_line), (3, 6));
        assert_eq!(b[0].der.as_deref(), Some(&[0, 1, 2, 3, 4][..]));
    }

    #[test]
    fn several_blocks_and_line_numbers() {
        let text = "-----BEGIN A-----\nAAEC\n-----END A-----\n\n-----BEGIN B-----\nAwQ=\n-----END B-----\n";
        let b = blocks(text);
        assert_eq!(b.len(), 2);
        assert_eq!((b[1].label, b[1].line, b[1].end_line), ("B", 5, 7));
    }

    #[test]
    fn encrypted_headers_and_bad_bodies() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAEC\n-----END RSA PRIVATE KEY-----\n";
        let b = blocks(text);
        assert!(b[0].encrypted);
        assert_eq!(b[0].der.as_deref(), Some(&[0, 1, 2][..]));

        let header_only = "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n";
        assert_eq!(blocks(header_only)[0].der, None);
        let not_base64 = "-----BEGIN CERTIFICATE-----\nAAE\n-----END CERTIFICATE-----\n";
        assert_eq!(blocks(not_base64)[0].der, None);
    }

    #[test]
    fn markers_that_are_not_blocks() {
        assert!(blocks("-----BEGIN CERTIFICATE-----\nAAEC\n").is_empty());
        assert!(blocks("print('-----BEGIN lower-----')").is_empty());
        assert!(blocks("-----BEGIN ").is_empty());
        let mismatched = "-----BEGIN A-----\nAAEC\n-----END B-----\n";
        assert!(blocks(mismatched).is_empty());
    }
}
