// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `.pqcignore` support (also accepted as `.scoras-pqcignore`).
//!
//! One entry per line; blank lines and lines starting with `#` are ignored.
//!
//! | Entry                 | Effect                                                   |
//! |-----------------------|----------------------------------------------------------|
//! | `vendor/`             | Skip a directory anywhere in the tree (not read at all). |
//! | `*.min.js`            | Skip files matching a glob anywhere in the tree.         |
//! | `/legacy/**/*.c`      | Leading `/` (or any inner `/`) anchors to the scan root. |
//! | `rule:weak-hash`      | Drop every finding of that rule.                         |
//! | `rule:weak-hash docs/**` | Drop that rule only under matching paths.             |
//! | `src/app.py:42`       | Drop the findings on that file and line.                 |
//!
//! Globs: `*` matches within a path segment, `?` one character, `**` any
//! number of segments. Paths are relative to the scan root with `/`
//! separators on every operating system. Suppressed counts are always shown
//! in the report, so an ignore file can never hide findings silently.

use std::path::Path;

use regex::Regex;

use crate::catalog;
use crate::model::Finding;

/// Default ignore file name, looked up at the scan root.
pub const FILE_NAME: &str = ".pqcignore";

/// Ignore file names accepted at the scan root, same format. Only one may
/// be present.
pub const FILE_NAMES: [&str; 2] = [FILE_NAME, ".scoras-pqcignore"];

/// A parsed ignore file.
#[derive(Debug, Default)]
pub struct IgnoreSet {
    paths: Vec<Regex>,
    rules: Vec<(String, Option<Regex>)>,
    lines: Vec<(String, usize)>,
    /// Problems found while parsing (unknown rule ids, bad lines).
    pub warnings: Vec<String>,
}

impl IgnoreSet {
    /// Parse ignore-file text.
    pub fn parse(text: &str) -> IgnoreSet {
        let mut set = IgnoreSet::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let n = i + 1;
            if let Some(rest) = line.strip_prefix("rule:") {
                let mut parts = rest.split_whitespace();
                let id = parts.next().unwrap_or("");
                let scope = parts.next();
                if parts.next().is_some() {
                    set.warnings
                        .push(format!("line {n}: expected `rule:<id> [glob]`, ignored"));
                    continue;
                }
                if catalog::rule(id).is_none() {
                    set.warnings
                        .push(format!("line {n}: unknown rule `{id}`, ignored"));
                    continue;
                }
                set.rules.push((id.to_string(), scope.map(glob_regex)));
                continue;
            }
            if let Some((file, num)) = line.rsplit_once(':')
                && !file.is_empty()
                && !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
            {
                match num.parse::<usize>() {
                    Ok(l) if l > 0 => set
                        .lines
                        .push((file.trim_start_matches("./").to_string(), l)),
                    _ => set
                        .warnings
                        .push(format!("line {n}: invalid line number `{num}`, ignored")),
                }
                continue;
            }
            set.paths.push(glob_regex(line));
        }
        set
    }

    /// Load an ignore file from disk.
    pub fn load(path: &Path) -> std::io::Result<IgnoreSet> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    /// True when the set has no entries.
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.rules.is_empty() && self.lines.is_empty()
    }

    /// Whether a relative path is excluded from the scan entirely.
    pub fn ignores_path(&self, rel: &str) -> bool {
        self.paths.iter().any(|re| re.is_match(rel))
    }

    /// Whether a finding is suppressed by a `rule:` or `<file>:<line>` entry.
    pub fn ignores_finding(&self, f: &Finding) -> bool {
        let file = f.file.as_deref();
        let by_rule = self.rules.iter().any(|(id, scope)| {
            *id == f.rule
                && match (scope, file) {
                    (None, _) => true,
                    (Some(re), Some(path)) => re.is_match(path),
                    (Some(_), None) => false,
                }
        });
        let by_line = match (file, f.line) {
            (Some(path), Some(line)) => self.lines.iter().any(|(p, l)| p == path && *l == line),
            _ => false,
        };
        by_rule || by_line
    }

    /// Remove suppressed findings; returns how many were removed.
    pub fn filter(&self, findings: &mut Vec<Finding>) -> usize {
        let before = findings.len();
        findings.retain(|f| !self.ignores_finding(f));
        before - findings.len()
    }
}

/// Translate a gitignore-style glob into an anchored regex over a
/// `/`-separated relative path. A match on a directory also covers
/// everything below it.
pub fn glob_regex(glob: &str) -> Regex {
    let dir_only = glob.ends_with('/');
    let g = glob.trim_end_matches('/');
    let anchored = g.starts_with('/') || g.contains('/');
    let g = g.trim_start_matches('/');
    let mut re = String::from(if anchored { "^" } else { "^(?:.*/)?" });
    let chars: Vec<char> = g.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
            }
            '*' => {
                re.push_str("[^/]*");
                i += 1;
            }
            '?' => {
                re.push_str("[^/]");
                i += 1;
            }
            c => {
                re.push_str(&regex::escape(&c.to_string()));
                i += 1;
            }
        }
    }
    re.push_str(if dir_only { "/.*$" } else { "(?:/.*)?$" });
    Regex::new(&re).unwrap_or_else(|_| Regex::new("^$").expect("valid fallback"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Severity};

    fn f(rule: &str, file: &str, line: usize) -> Finding {
        let mut f = Finding::new(
            rule,
            Category::WeakAlgorithm,
            Severity::Medium,
            String::new(),
        );
        f.file = Some(file.into());
        f.line = Some(line);
        f
    }

    #[test]
    fn globs() {
        let s = IgnoreSet::parse("vendor/\n*.min.js\n/legacy/**/*.c\ndocs/*.md\n");
        assert!(s.ignores_path("vendor/a.js"));
        assert!(s.ignores_path("web/vendor/lib/x.js"));
        assert!(!s.ignores_path("vendor.js"));
        assert!(s.ignores_path("static/app.min.js"));
        assert!(!s.ignores_path("static/app.js"));
        assert!(s.ignores_path("legacy/a/b/old.c"));
        assert!(s.ignores_path("legacy/old.c"));
        assert!(!s.ignores_path("src/legacy/old.c"), "anchored");
        assert!(s.ignores_path("docs/intro.md"));
        assert!(
            !s.ignores_path("docs/sub/intro.md"),
            "* stays in one segment"
        );
    }

    #[test]
    fn rules_and_lines() {
        let s = IgnoreSet::parse(
            "# comment\n\nrule:weak-hash\nrule:rsa tests/**\nsrc/app.py:42\n./src/b.py:7\n",
        );
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        assert!(s.ignores_finding(&f("weak-hash", "a.py", 1)));
        assert!(s.ignores_finding(&f("rsa", "tests/t.py", 3)));
        assert!(!s.ignores_finding(&f("rsa", "src/t.py", 3)));
        assert!(s.ignores_finding(&f("ecdh-dh", "src/app.py", 42)));
        assert!(!s.ignores_finding(&f("ecdh-dh", "src/app.py", 43)));
        assert!(s.ignores_finding(&f("ecdh-dh", "src/b.py", 7)));
    }

    #[test]
    fn filter_keeps_the_rest() {
        let s = IgnoreSet::parse("rule:weak-hash\n");
        let mut v = vec![f("weak-hash", "a", 1), f("rsa", "a", 2)];
        assert_eq!(s.filter(&mut v), 1);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule, "rsa");
    }

    #[test]
    fn warnings_for_bad_entries() {
        let s = IgnoreSet::parse("rule:no-such-rule\nrule:rsa a b\nsrc/x.py:0\n");
        assert_eq!(s.warnings.len(), 3, "{:?}", s.warnings);
        assert!(s.is_empty());
    }
}
