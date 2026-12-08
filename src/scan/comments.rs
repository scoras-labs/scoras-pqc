// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Comments in the languages that have no syntax tree here.
//!
//! A sentence that names an algorithm is not a use of it. Where a file has a
//! syntax tree, the tree says what is a comment. Everywhere else this module
//! does, from the comment markers of the language: enough to tell
//! `// SHA-1 is not supported` from a call, and no more.
//!
//! A mistake towards "code" keeps a finding that is only text, which is
//! what happened before. A mistake towards "comment" hides a finding, so the
//! reading is cautious where the two can be confused:
//!
//! - a marker inside a string that starts on the same line is not a comment;
//! - `#` starts a comment only at the start of a word, so `$#` and `a#b` in
//!   a shell script are not comments;
//! - a block comment that opens after code and does not close on the same
//!   line counts only in the languages whose strings end with the line
//!   (C, C++, Objective-C): elsewhere the line may be inside a string that
//!   started above it;
//! - a block comment that never closes is not a comment.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::ast;

/// The most bytes of a line whose strings are read.
const MAX_LINE: usize = 2000;

/// The content of the string literal of `line` that holds the byte `at`.
fn literal_around(line: &str, at: usize) -> Option<Range<usize>> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let quote = bytes[i];
        if !matches!(quote, b'"' | b'\'' | b'`') {
            i += 1;
            continue;
        }
        let open = i + 1;
        let mut close = open;
        while close < bytes.len() && bytes[close] != quote {
            close += if bytes[close] == b'\\' { 2 } else { 1 };
        }
        if close >= bytes.len() {
            // Not a string: an apostrophe, a lifetime.
            i += 1;
            continue;
        }
        if (open..close).contains(&at) {
            return Some(open..close);
        }
        i = close + 1;
    }
    None
}

/// The line of `text` that holds the byte `at`, and where it starts.
fn line_at(text: &str, at: usize) -> (usize, &str) {
    let start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let end = text[at..].find('\n').map_or(text.len(), |i| at + i);
    (start, &text[start..end])
}

/// The strings that read as a sentence, among those that hold one of the
/// matches at `offsets`: the text of an error or of a notice names an
/// algorithm without using it
/// (`throw new IllegalArgumentException("MD5 is not accepted")`). Embedded
/// code, a command line and a short value are not text, and neither is a
/// string that runs a command inside it.
pub(crate) fn sentences(text: &str, offsets: &[usize]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for &at in offsets {
        let (start, line) = line_at(text, at);
        if line.len() > MAX_LINE {
            continue;
        }
        let Some(literal) = literal_around(line, at - start) else {
            continue;
        };
        let content = &line[literal.clone()];
        if !content.contains("$(") && !content.contains('`') && ast::reads_as_prose(content) {
            out.push(start + literal.start..start + literal.end);
        }
    }
    out
}

/// The names that the code refuses, among the matches at `offsets`: a
/// string that is compared with a value, on a line that the next one
/// answers with an error.
///
/// ```java
/// if (algorithm.equalsIgnoreCase("MD5")) {
///     throw new IllegalArgumentException("not accepted");
/// }
/// ```
pub(crate) fn refusals(text: &str, offsets: &[usize]) -> Vec<Range<usize>> {
    static COMPARED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:[=!]==?|\.(?:equals|equalsIgnoreCase|Equals|eql\?)\s*\(|\bcase)\s*$")
            .expect("valid pattern")
    });
    static COMPARES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:[=!]==?|\.(?:equals|equalsIgnoreCase|Equals|eql\?)\s*\()")
            .expect("valid pattern")
    });
    static REFUSES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:throw\b|raise\b|panic\s*\(|die\s*\(|abort\s*\(|return\s+Err\s*\()")
            .expect("valid pattern")
    });
    let mut out = Vec::new();
    for &at in offsets {
        let (start, line) = line_at(text, at);
        if line.len() > MAX_LINE {
            continue;
        }
        let Some(literal) = literal_around(line, at - start) else {
            continue;
        };
        let (before, after) = (&line[..literal.start - 1], &line[literal.end + 1..]);
        if line[literal.clone()].contains(' ')
            || !(COMPARED.is_match(before) || COMPARES.is_match(after))
        {
            continue;
        }
        let rest = &text[(start + line.len()).min(text.len())..];
        let answered = rest
            .lines()
            .filter(|l| !l.trim().is_empty())
            .take(2)
            .any(|l| REFUSES.is_match(l));
        if answered {
            out.push(start + literal.start..start + literal.end);
        }
    }
    out
}

/// Where on a line a marker starts a comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// Anywhere outside a string.
    Anywhere,
    /// At the start of a word: first on the line or after a blank.
    Word,
    /// Only as the first thing on the line.
    Line,
}

/// A block of documentation between two lines that start with a keyword.
#[derive(Debug, Clone, Copy)]
struct Doc {
    /// How the first line starts.
    open: &'static str,
    /// How the last line starts.
    close: &'static str,
}

/// The comment syntax of a family of languages.
#[derive(Debug)]
pub(crate) struct Style {
    /// Markers of a comment that runs to the end of the line.
    line: &'static [(&'static str, At)],
    /// The two markers of a block comment.
    block: Option<(&'static str, &'static str)>,
    /// Block comments nest.
    nested: bool,
    /// Strings end with the line, so a block comment can open after code
    /// and close on a later line.
    carry: bool,
    /// The characters that start and end a string.
    quotes: &'static [u8],
    /// `'` delimits one character, and is also written alone (a lifetime).
    chars: bool,
    /// Documentation blocks of the language.
    doc: Option<Doc>,
    /// What looks like a line marker and is not one (`#[` in PHP, an
    /// attribute).
    except: Option<&'static str>,
}

const C: Style = Style {
    line: &[("//", At::Anywhere)],
    block: Some(("/*", "*/")),
    nested: false,
    carry: true,
    quotes: b"\"",
    chars: true,
    doc: None,
    except: None,
};

/// The languages with the comments of C whose strings can span lines.
const C_LIKE: Style = Style { carry: false, ..C };

const RUST: Style = Style {
    nested: true,
    ..C_LIKE
};

const SLASHES: Style = Style {
    block: None,
    ..C_LIKE
};

const PHP: Style = Style {
    line: &[("//", At::Anywhere), ("#", At::Word)],
    quotes: b"\"'",
    chars: false,
    except: Some("#["),
    ..C_LIKE
};

const HASH: Style = Style {
    line: &[("#", At::Word)],
    block: None,
    nested: false,
    carry: false,
    quotes: b"\"'",
    chars: false,
    doc: None,
    except: None,
};

const RUBY: Style = Style {
    doc: Some(Doc {
        open: "=begin",
        close: "=end",
    }),
    ..HASH
};

const PERL: Style = Style {
    doc: Some(Doc {
        open: "=",
        close: "=cut",
    }),
    ..HASH
};

const POWERSHELL: Style = Style {
    block: Some(("<#", "#>")),
    ..HASH
};

const JULIA: Style = Style {
    block: Some(("#=", "=#")),
    nested: true,
    ..HASH
};

/// `#` and, first on the line, `;`: INI files and the many formats that
/// follow them.
const INI: Style = Style {
    line: &[("#", At::Word), (";", At::Line)],
    ..HASH
};

const PROPERTIES: Style = Style {
    line: &[("#", At::Line), ("!", At::Line)],
    quotes: b"",
    ..HASH
};

const HCL: Style = Style {
    line: &[("//", At::Anywhere), ("#", At::Word)],
    block: Some(("/*", "*/")),
    ..HASH
};

const SQL: Style = Style {
    line: &[("--", At::Anywhere)],
    block: Some(("/*", "*/")),
    quotes: b"'\"",
    ..HASH
};

const LUA: Style = Style {
    line: &[("--", At::Anywhere)],
    block: Some(("--[[", "]]")),
    ..HASH
};

const HASKELL: Style = Style {
    line: &[("--", At::Word)],
    block: Some(("{-", "-}")),
    nested: true,
    quotes: b"\"",
    chars: true,
    ..HASH
};

const ERLANG: Style = Style {
    line: &[("%", At::Anywhere)],
    quotes: b"\"",
    ..HASH
};

const LISP: Style = Style {
    line: &[(";", At::Anywhere)],
    quotes: b"\"",
    ..HASH
};

const BATCH: Style = Style {
    line: &[("::", At::Line), ("rem ", At::Line), ("REM ", At::Line)],
    quotes: b"",
    ..HASH
};

const XML: Style = Style {
    line: &[],
    block: Some(("<!--", "-->")),
    carry: true,
    quotes: b"",
    ..HASH
};

/// The comment syntax of a file, from its name. `None` for the languages
/// with a syntax tree (the tree decides) and for the formats not known
/// here, where every line stays code.
pub(crate) fn style_for(rel: &str) -> Option<&'static Style> {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    match name.as_str() {
        "dockerfile" | "containerfile" | "makefile" => return Some(&HASH),
        "vagrantfile" => return Some(&RUBY),
        "jenkinsfile" => return Some(&C_LIKE),
        ".npmrc" | ".pypirc" | ".gitconfig" => return Some(&INI),
        ".yarnrc" | ".netrc" | ".curlrc" | ".wgetrc" | "sshd_config" | "ssh_config" | ".env" => {
            return Some(&HASH);
        }
        _ if name.starts_with(".env.") => return Some(&HASH),
        _ => {}
    }
    let (_, ext) = name.rsplit_once('.')?;
    Some(match ext {
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "m" | "mm" => &C,
        "java" | "kt" | "kts" | "scala" | "groovy" | "gradle" | "cs" | "swift" | "dart" | "sol" => {
            &C_LIKE
        }
        "rs" => &RUST,
        "zig" | "fs" => &SLASHES,
        "php" => &PHP,
        "sh" | "bash" | "zsh" | "ksh" | "dockerfile" | "r" | "ex" | "exs" | "nim" | "env" => &HASH,
        "rb" => &RUBY,
        "pl" | "pm" => &PERL,
        "ps1" | "psm1" => &POWERSHELL,
        "jl" => &JULIA,
        "ini" | "cfg" | "conf" | "cnf" => &INI,
        "properties" => &PROPERTIES,
        "tf" | "tfvars" | "hcl" => &HCL,
        "sql" => &SQL,
        "lua" => &LUA,
        "hs" => &HASKELL,
        "erl" => &ERLANG,
        "clj" => &LISP,
        "bat" | "cmd" => &BATCH,
        "xml" | "plist" => &XML,
        _ => return None,
    })
}

/// The comment syntax of a file for a reading that has no tree at hand,
/// which includes the languages that have one: `#` in Python, the markers
/// of C in JavaScript, TypeScript and Go. Docstrings are not comments here.
pub(crate) fn any_style_for(rel: &str) -> Option<&'static Style> {
    style_for(rel).or_else(|| {
        let (_, ext) = rel.rsplit_once('.')?;
        match ext.to_ascii_lowercase().as_str() {
            "py" | "pyi" => Some(&HASH),
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "go" => Some(&C_LIKE),
            _ => None,
        }
    })
}

/// The byte ranges of `text` that are comments in `style`.
pub(crate) fn spans(text: &str, style: &Style) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut state = State::default();
    let mut start = 0;
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_end_matches(['\n', '\r']);
        let at = start;
        start += raw.len();
        if let Some(doc) = style.doc
            && state.depth == 0
        {
            if state.doc {
                out.push(at..at + line.len());
                state.doc = !line.starts_with(doc.close);
                continue;
            }
            if opens_doc(line, &doc) {
                state.doc = !line.starts_with(doc.close);
                out.push(at..at + line.len());
                continue;
            }
        }
        scan_line(line, at, style, &mut state, &mut out);
    }
    // A block comment that never closes is not one: the marker was
    // something else, and what follows it is code.
    if state.depth > 0 {
        out.truncate(state.block_from);
    }
    out
}

/// What carries from one line to the next.
#[derive(Debug, Default)]
struct State {
    /// How many block comments are open.
    depth: usize,
    /// The number of ranges there were when the open block comment started.
    block_from: usize,
    /// Inside a documentation block.
    doc: bool,
}

/// Whether the line starts a documentation block: the keyword, followed by
/// a letter when the keyword is only a sign (`=head1`, not `= 1`).
fn opens_doc(line: &str, doc: &Doc) -> bool {
    let Some(rest) = line.strip_prefix(doc.open) else {
        return false;
    };
    if doc.open.ends_with(|c: char| c.is_ascii_alphabetic()) {
        !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    } else {
        rest.starts_with(|c: char| c.is_ascii_alphabetic())
    }
}

/// Add the comments of one line, which starts at byte `at` of the file.
fn scan_line(line: &str, at: usize, style: &Style, state: &mut State, out: &mut Vec<Range<usize>>) {
    let b = line.as_bytes();
    let mut i = 0;
    // Where the comment that is open started on this line.
    let mut from = (state.depth > 0).then_some(0);
    let mut quote = None;
    // Something other than blanks came before, outside a comment.
    let mut code = false;
    while i < b.len() {
        if state.depth > 0 {
            let (open, close) = style.block.expect("an open block has markers");
            if style.nested && b[i..].starts_with(open.as_bytes()) {
                state.depth += 1;
                i += open.len();
            } else if b[i..].starts_with(close.as_bytes()) {
                state.depth -= 1;
                i += close.len();
                if state.depth == 0 {
                    out.push(at + from.take().unwrap_or(0)..at + i);
                }
            } else {
                i += 1;
            }
            continue;
        }
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if let Some((open, close)) = style.block
            && b[i..].starts_with(open.as_bytes())
        {
            let closes_here = line[i + open.len()..].contains(close);
            if closes_here || style.carry || !code {
                state.depth = 1;
                state.block_from = out.len();
                from = Some(i);
            } else {
                code = true;
            }
            i += open.len();
            continue;
        }
        let word = i == 0 || b[i - 1].is_ascii_whitespace();
        let excepted = style
            .except
            .is_some_and(|e| b[i..].starts_with(e.as_bytes()));
        let marker = style
            .line
            .iter()
            .find(|(m, _)| b[i..].starts_with(m.as_bytes()))
            .filter(|_| !excepted);
        if let Some((_, when)) = marker
            && match when {
                At::Anywhere => true,
                At::Word => word,
                At::Line => !code,
            }
        {
            out.push(at + i..at + b.len());
            return;
        }
        if c == b'\'' && style.chars {
            i += character(&b[i..]);
            code = true;
            continue;
        }
        if style.quotes.contains(&c) {
            quote = Some(c);
        }
        if !c.is_ascii_whitespace() {
            code = true;
        }
        i += 1;
    }
    if state.depth > 0 {
        out.push(at + from.unwrap_or(0)..at + b.len());
    }
}

/// The length of what starts with `'`: a character (`'a'`, `'\n'`,
/// `'\u{1F600}'`, `'"'`), or the quote alone when it is not one (a
/// lifetime, an apostrophe).
fn character(b: &[u8]) -> usize {
    // The longest escape, `'\u{10FFFF}'`, has 12 bytes.
    const LONGEST: usize = 12;
    if b.get(1) == Some(&b'\\') {
        return b
            .iter()
            .take(LONGEST)
            .skip(3)
            .position(|c| *c == b'\'')
            .map_or(1, |n| n + 4);
    }
    for len in 1..=4 {
        let one = std::str::from_utf8(b.get(1..1 + len).unwrap_or_default())
            .is_ok_and(|s| s.chars().count() == 1);
        if one && b.get(1 + len) == Some(&b'\'') {
            return len + 2;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str, word: &str) -> Vec<usize> {
        vec![text.find(word).expect("the word is in the text")]
    }

    #[test]
    fn a_sentence_in_a_string_is_text() {
        for (text, word) in [
            (
                r#"throw new IllegalArgumentException("MD5 is not accepted for new uploads");"#,
                "MD5",
            ),
            (
                r#"[Obsolete("Use Sha256Hex: MD5 is kept for the old clients only")]"#,
                "MD5",
            ),
            (
                r#"unreachable!("DES does not support the counter mode")"#,
                "DES",
            ),
            (
                "die('The SHA-1 digest of the upload did not match');",
                "SHA-1",
            ),
        ] {
            let found = sentences(text, &at(text, word));
            assert_eq!(found.len(), 1, "{text}");
            assert!(found[0].contains(&text.find(word).unwrap()), "{text}");
        }
        for (text, word) in [
            // A value, embedded code, a command line.
            (
                r#"MessageDigest digest = MessageDigest.getInstance("MD5");"#,
                "MD5",
            ),
            (
                r#"String sql = "UPDATE users SET password = md5(?) WHERE id = ?";"#,
                "md5",
            ),
            (r#"run("openssl dgst -md5 archive.tar");"#, "md5"),
            // A string that runs a command.
            (
                r#"echo "The MD5 of the archive is $(openssl md5 archive.tar) as of today""#,
                "MD5",
            ),
            // Not in a string.
            (
                r#"digest = MD5.Create(); log("the digest of the body is ready now");"#,
                "MD5",
            ),
            // An apostrophe is not a string.
            (
                "let digest: Md5<'a> = md5::compute(body); // it's the checksum of the body",
                "md5",
            ),
        ] {
            assert!(sentences(text, &at(text, word)).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_name_that_the_code_refuses() {
        for (text, word) in [
            (
                "if (algorithm.equalsIgnoreCase(\"MD5\")) {\n    throw new IllegalArgumentException(\"not accepted\");\n}\n",
                "MD5",
            ),
            (
                "if (\"SHA1\".equals(name)) {\n\n    throw new IllegalStateException();\n}\n",
                "SHA1",
            ),
            (
                "if name == 'md5'\n  raise ArgumentError, 'refused'\nend\n",
                "md5",
            ),
            (
                "if algorithm == \"sha1\" {\n    return Err(Error::Refused);\n}\n",
                "sha1",
            ),
        ] {
            assert_eq!(refusals(text, &at(text, word)).len(), 1, "{text}");
        }
        for (text, word) in [
            // The comparison chooses the algorithm.
            (
                "if (algorithm.equals(\"MD5\")) {\n    digest = MessageDigest.getInstance(algorithm);\n}\n",
                "MD5",
            ),
            // Not a comparison.
            (
                "digest = MessageDigest.getInstance(\"MD5\");\nthrow new IllegalStateException();\n",
                "MD5",
            ),
            // The error is too far to be the answer.
            (
                "if (name.equals(\"MD5\")) {\n    count++;\n    log(name);\n    throw new IllegalStateException();\n}\n",
                "MD5",
            ),
        ] {
            assert!(refusals(text, &at(text, word)).is_empty(), "{text}");
        }
    }

    /// The text of each comment of `text` in the style of `name`.
    fn comments<'a>(name: &str, text: &'a str) -> Vec<&'a str> {
        let style = style_for(name).expect("a style for the file");
        spans(text, style).into_iter().map(|r| &text[r]).collect()
    }

    #[test]
    fn c_line_and_block_comments() {
        assert_eq!(comments("a.c", "int x; // SHA-1 here\n"), ["// SHA-1 here"]);
        assert_eq!(
            comments("a.c", "int x; /* MD5 */ int y; /* RC4 */\n"),
            ["/* MD5 */", "/* RC4 */"]
        );
        assert_eq!(
            comments("a.c", "/*\n * MD5 is not supported.\n */\nint x;\n"),
            ["/*", " * MD5 is not supported.", " */"]
        );
        // A comment that opens after code and closes below.
        assert_eq!(
            comments("a.c", "int n; /* entries in the\n   table */\nint m;\n"),
            ["/* entries in the", "   table */"]
        );
    }

    #[test]
    fn markers_in_strings_are_not_comments() {
        assert!(comments("a.c", "char *u = \"http://example.com/md5\";\n").is_empty());
        assert!(comments("a.c", "char *g = \"src/*.c\"; int md5;\n").is_empty());
        assert_eq!(
            comments("a.c", "char *s = \"a \\\" // b\"; // real\n"),
            ["// real"]
        );
        // A quote written as a character does not open a string.
        assert_eq!(comments("a.c", "char q = '\"'; // after\n"), ["// after"]);
        assert_eq!(comments("a.c", "char q = '\\''; // after\n"), ["// after"]);
        assert!(comments("a.sh", "echo \"# not a comment\" md5sum\n").is_empty());
    }

    #[test]
    fn a_block_that_opens_after_code_needs_strings_that_end_with_the_line() {
        // In Java the line may be inside a text block that started above.
        let text = "    Use patterns like src/*.java\n    \"\"\";\nint md5;\n/* real */\n";
        assert_eq!(comments("A.java", text), ["/* real */"]);
        // First on its line, a block comment counts in every language.
        assert_eq!(
            comments("A.java", "/**\n * MD5 is not supported.\n */\nclass A {}\n"),
            ["/**", " * MD5 is not supported.", " */"]
        );
    }

    #[test]
    fn a_block_that_never_closes_is_not_a_comment() {
        assert!(comments("a.c", "int x; /* open\nint md5;\n").is_empty());
        assert_eq!(
            comments("a.c", "// first\nint x; /* open\nint md5;\n"),
            ["// first"]
        );
    }

    #[test]
    fn rust_comments_nest_and_lifetimes_are_not_strings() {
        assert_eq!(
            comments("a.rs", "/* a /* b */ still */ fn f() {}\n"),
            ["/* a /* b */ still */"]
        );
        assert_eq!(
            comments("a.rs", "fn f<'a>(x: &'a str) {} // SHA-1\n"),
            ["// SHA-1"]
        );
        assert_eq!(
            comments("a.rs", "/// Notably, MD5 is not supported.\nfn f() {}\n"),
            ["/// Notably, MD5 is not supported."]
        );
        assert_eq!(comments("a.rs", "let c = 'é'; // x\n"), ["// x"]);
        assert_eq!(comments("a.rs", "let c = '\\u{1F600}'; // x\n"), ["// x"]);
    }

    #[test]
    fn hash_starts_a_comment_only_at_the_start_of_a_word() {
        assert_eq!(
            comments("a.sh", "# The old key\necho ok # done\n"),
            ["# The old key", "# done"]
        );
        assert!(comments("a.sh", "echo $# ${#name} a#b\n").is_empty());
        assert!(comments("a.pl", "my $last = $#items; s#md5#sha1#;\n").is_empty());
        assert_eq!(comments("Dockerfile", "# base\nRUN x\n"), ["# base"]);
    }

    #[test]
    fn documentation_blocks() {
        // What follows `__END__` can be code that is loaded later, so only
        // the documentation in it is text.
        let perl = "use strict;\n=head1 NAME\n\nMD5 digests\n\n=cut\nmy $x = 1;\n__END__\nsub late { md5($x) }\n=pod\n\nSHA-1 notes\n";
        assert_eq!(
            comments("A.pm", perl),
            [
                "=head1 NAME",
                "",
                "MD5 digests",
                "",
                "=cut",
                "=pod",
                "",
                "SHA-1 notes"
            ]
        );
        // An assignment that starts a line is not documentation.
        assert!(comments("a.pl", "= 1;\n").is_empty());
        let ruby = "x = 1\n=begin\nMD5 here\n=end\ny = 2\n";
        assert_eq!(comments("a.rb", ruby), ["=begin", "MD5 here", "=end"]);
    }

    #[test]
    fn configuration_formats() {
        assert_eq!(
            comments("a.ini", "; old\nkey = a ; b\n# c\n"),
            ["; old", "# c"]
        );
        assert_eq!(
            comments("a.properties", "# a\n! b\nurl=http://example.com/#x\n"),
            ["# a", "! b"]
        );
        assert_eq!(
            comments("main.tf", "# a\n// b\n/* c */\nx = 1\n"),
            ["# a", "// b", "/* c */"]
        );
        assert_eq!(
            comments("a.xml", "<a>\n<!-- MD5\n  SHA-1 -->\n</a>\n"),
            ["<!-- MD5", "  SHA-1 -->"]
        );
    }

    #[test]
    fn other_languages() {
        assert_eq!(
            comments("a.sql", "SELECT '--x'; -- MD5\n/* a */\n"),
            ["-- MD5", "/* a */"]
        );
        assert_eq!(
            comments("a.lua", "--[[ a\nb ]]\nx = 1 -- c\n"),
            ["--[[ a", "b ]]", "-- c"]
        );
        assert_eq!(
            comments("a.php", "#[Attr]\n# a\n$x = 1; // b\n"),
            ["# a", "// b"]
        );
        assert_eq!(
            comments("a.ps1", "<# a\nb #>\n$x # c\n"),
            ["<# a", "b #>", "# c"]
        );
        assert_eq!(
            comments("a.bat", "REM a\n:: b\necho c\n"),
            ["REM a", ":: b"]
        );
    }

    #[test]
    fn languages_with_a_tree_have_no_style() {
        for name in ["a.py", "a.js", "a.ts", "a.go", "a.json", "a.yaml", "a.toml"] {
            assert!(style_for(name).is_none(), "{name}");
        }
    }
}
