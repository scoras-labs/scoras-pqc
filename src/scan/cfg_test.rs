// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Rust test code inside production files: the item after `#[cfg(test)]`
//! (usually `mod tests { ... }`) is test code, whatever the file path. So is
//! the item after `#[cfg(all(test, ...))]`: every condition of `all` must
//! hold, and one of them is `test`.
//!
//! The extent of the item is found by counting braces outside comments,
//! string, raw-string and character literals. This is a lexer, not a parser:
//! macros that build braces from tokens can confuse it, in which case the
//! item ends early or at the end of the file.

/// The rest of the line after an attribute that compiles its item only for
/// tests: `#[cfg(test)]`, or `#[cfg(all(...))]` with `test` as one of its
/// conditions. `any(test, ...)` and `not(test)` are not such attributes.
fn after_test_only(line: &str) -> Option<&str> {
    let predicate_on = line.strip_prefix("#[cfg(")?;
    // The parenthesis that closes `cfg(`.
    let mut depth = 1usize;
    let mut end = None;
    for (i, c) in predicate_on.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end?;
    let rest = predicate_on[end + 1..].strip_prefix(']')?;
    let predicate = predicate_on[..end].trim();
    let test_only = predicate == "test"
        || predicate
            .strip_prefix("all(")
            .and_then(|p| p.strip_suffix(')'))
            .is_some_and(|conditions| top_level(conditions).any(|c| c.trim() == "test"));
    test_only.then_some(rest)
}

/// The conditions of a predicate, split at the commas outside parentheses
/// and strings.
fn top_level(conditions: &str) -> impl Iterator<Item = &str> {
    let (mut depth, mut quoted, mut start) = (0usize, false, 0usize);
    let mut out = Vec::new();
    for (i, c) in conditions.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            ',' if !quoted && depth == 0 => {
                out.push(&conditions[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&conditions[start..]);
    out.into_iter()
}

/// 1-based inclusive line ranges of the items compiled only for tests
/// (`#[cfg(test)]`, `#[cfg(all(test, ...))]`), in order.
pub fn test_line_ranges(text: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        let Some(rest) = after_test_only(trimmed) else {
            i += 1;
            continue;
        };
        // The item starts on this line or on the next line that is not
        // blank, a comment or another attribute.
        let mut first = i;
        if rest.trim().is_empty() {
            first = i + 1;
            while first < lines.len() && is_preamble(lines[first]) {
                first += 1;
            }
            if first == lines.len() {
                break;
            }
        }
        let end = item_end(&lines, first);
        out.push((i + 1, end + 1));
        i = end + 1;
    }
    out
}

/// True when `line` (1-based) falls in one of `ranges`.
pub fn contains(ranges: &[(usize, usize)], line: usize) -> bool {
    ranges.iter().any(|&(a, b)| a <= line && line <= b)
}

fn is_preamble(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with("//") || t.starts_with("#[")
}

#[derive(Clone, Copy)]
enum State {
    Code,
    /// Block comment, with nesting depth.
    Block(usize),
    Str,
    /// Raw string with this many `#`.
    Raw(usize),
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Index of the last line of the item that starts at `first`: the line
/// where its first brace block closes, or the line of a `;` that comes
/// before any brace (`mod tests;`, `use ...;`).
fn item_end(lines: &[&str], first: usize) -> usize {
    let mut state = State::Code;
    let mut depth = 0usize;
    let mut opened = false;
    for (n, line) in lines.iter().enumerate().skip(first) {
        let ch: Vec<char> = line.chars().collect();
        let mut k = 0;
        while k < ch.len() {
            let c = ch[k];
            let next = ch.get(k + 1).copied();
            match state {
                State::Block(d) => {
                    if c == '*' && next == Some('/') {
                        state = if d == 1 {
                            State::Code
                        } else {
                            State::Block(d - 1)
                        };
                        k += 2;
                        continue;
                    }
                    if c == '/' && next == Some('*') {
                        state = State::Block(d + 1);
                        k += 2;
                        continue;
                    }
                }
                State::Str => {
                    if c == '\\' {
                        k += 2;
                        continue;
                    }
                    if c == '"' {
                        state = State::Code;
                    }
                }
                State::Raw(h) => {
                    if c == '"' && (1..=h).all(|t| ch.get(k + t) == Some(&'#')) {
                        state = State::Code;
                        k += 1 + h;
                        continue;
                    }
                }
                State::Code => {
                    if c == '/' && next == Some('/') {
                        break;
                    }
                    if c == '/' && next == Some('*') {
                        state = State::Block(1);
                        k += 2;
                        continue;
                    }
                    if let Some(h) = raw_string_start(&ch, k) {
                        state = State::Raw(h);
                        k += 2 + h;
                        continue;
                    }
                    match c {
                        '"' => state = State::Str,
                        '\'' => {
                            k += char_literal_len(&ch, k);
                            continue;
                        }
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => {
                            depth = depth.saturating_sub(1);
                            if opened && depth == 0 {
                                return n;
                            }
                        }
                        ';' if !opened => return n,
                        _ => {}
                    }
                }
            }
            k += 1;
        }
    }
    lines.len().saturating_sub(1).max(first)
}

/// `r"`, `r#"`, `br##"` and so on at `k`: the number of `#`.
fn raw_string_start(ch: &[char], k: usize) -> Option<usize> {
    if ch[k] != 'r' {
        return None;
    }
    let before = k.checked_sub(1).map(|i| ch[i]);
    let prefix_ok = match before {
        None => true,
        Some('b') => k < 2 || !is_ident(ch[k - 2]),
        Some(p) => !is_ident(p),
    };
    if !prefix_ok {
        return None;
    }
    let h = ch[k + 1..].iter().take_while(|&&c| c == '#').count();
    (ch.get(k + 1 + h) == Some(&'"')).then_some(h)
}

/// Length of a character literal at `k` (`'{'`, `'\n'`, `'\u{7d}'`), or 1
/// for a lifetime or label (`'a`).
fn char_literal_len(ch: &[char], k: usize) -> usize {
    if ch.get(k + 1) == Some(&'\\') {
        return ch[k + 2..]
            .iter()
            .position(|&c| c == '\'')
            .map_or(1, |p| p + 3);
    }
    if ch.get(k + 2) == Some(&'\'') {
        return 3;
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_with_test_is_test_only() {
        for attribute in [
            "#[cfg(all(test, feature = \"std\"))]",
            "#[cfg(all(feature = \"std\", test))]",
            "#[cfg(all(test, any(unix, windows)))]",
        ] {
            let src = format!(
                "fn real() {{}}\n{attribute}\nmod tests {{\n    fn t() {{}}\n}}\nfn after() {{}}\n"
            );
            assert_eq!(test_line_ranges(&src), [(2, 5)], "{attribute}");
        }
        for attribute in [
            "#[cfg(any(test, feature = \"testing\"))]",
            "#[cfg(not(test))]",
            "#[cfg(all(not(test), feature = \"std\"))]",
            "#[cfg(all(feature = \"test\", unix))]",
            "#[cfg(feature = \"std\")]",
        ] {
            let src = format!("{attribute}\nmod m {{\n    fn t() {{}}\n}}\n");
            assert!(test_line_ranges(&src).is_empty(), "{attribute}");
        }
    }

    #[test]
    fn module_after_attribute() {
        let src = "fn real() {}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn t() { assert!(true); }\n}\n\nfn after() {}\n";
        assert_eq!(test_line_ranges(src), vec![(3, 8)]);
    }

    #[test]
    fn braces_in_literals_and_comments_do_not_count() {
        let src = concat!(
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    const A: &str = \"}}}\";\n",
            "    const B: &str = r#\"\n",
            "        } \" }\n",
            "    \"#;\n",
            "    const C: char = '}';\n",
            "    const D: char = '\\u{7d}';\n",
            "    fn f<'a>(x: &'a str) -> &'a str { x } // }\n",
            "    /* } /* nested } */ } */\n",
            "}\n",
            "fn production() { let k = rsa::RsaPrivateKey::new(); }\n",
        );
        assert_eq!(test_line_ranges(src), vec![(1, 11)]);
    }

    #[test]
    fn attribute_and_item_on_one_line_and_items_without_body() {
        let src = "#[cfg(test)] mod t { fn x() {} }\nfn p() {}\n#[cfg(test)]\nmod external;\nfn q() {}\n#[cfg(test)]\n// helper\n#[allow(dead_code)]\nfn helper() {\n}\n";
        assert_eq!(test_line_ranges(src), vec![(1, 1), (3, 4), (6, 10)]);
    }

    #[test]
    fn other_cfgs_are_not_tests() {
        let src = "#[cfg(not(test))]\nmod a {}\n#[cfg(feature = \"test\")]\nmod b {}\n";
        assert!(test_line_ranges(src).is_empty());
    }

    #[test]
    fn unterminated_item_runs_to_the_end() {
        let src = "#[cfg(test)]\nmod tests {\n    fn t() {\n";
        assert_eq!(test_line_ranges(src), vec![(1, 3)]);
        assert!(test_line_ranges("#[cfg(test)]\n").is_empty());
    }

    #[test]
    fn ranges_lookup() {
        let r = [(3, 8), (12, 12)];
        assert!(contains(&r, 3) && contains(&r, 8) && contains(&r, 12));
        assert!(!contains(&r, 2) && !contains(&r, 9) && !contains(&r, 13));
    }
}
