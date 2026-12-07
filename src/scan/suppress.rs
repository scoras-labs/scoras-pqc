// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Inline suppressions: a comment that silences named rules on one line,
//! with a mandatory reason and an optional expiry date.
//!
//! ```text
//! h = md5(body)  # scoras-pqc: ignore[weak-hash] reason="cache key, not security" until=2027-06-30
//! ```
//!
//! - A marker on a line that has code applies to that line. A marker on a
//!   line that holds only a comment applies to the next non-blank line.
//! - Several rules: `ignore[weak-hash,rsa]`. There is no wildcard.
//! - Without a non-empty `reason`, with an unknown rule or with an invalid
//!   `until`, the marker is rejected: the findings stay and the output says
//!   why.
//! - After `until` (the last day it holds), the marker has expired: the
//!   findings come back and the output says so.
//!
//! Any comment syntax works: the marker must follow a comment opener (`#`,
//! `//`, `/*`, `*`, `--`, `<!--`, `;`, `%`, `'`, `REM`), and only the text
//! from `scoras-pqc:` on is read. Prose that mentions the syntax, such as
//! `` `scoras-pqc: ignore[...]` `` in documentation, is not a marker.
//! Suppressed findings keep their fingerprints and are listed, with the
//! reason, in their own report section.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::catalog;
use crate::model::Finding;

/// Where a marker stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuppressionStatus {
    /// Valid and in force: matching findings are suppressed.
    Active,
    /// Valid, but `until` has passed: nothing is suppressed.
    Expired,
    /// Invalid (no reason, unknown rule, bad date): nothing is suppressed.
    Rejected,
}

impl SuppressionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
        }
    }
}

/// One inline marker and what it suppressed.
#[derive(Debug, Clone)]
pub struct Suppression {
    pub file: String,
    /// Line of the marker.
    pub line: usize,
    /// Line it applies to.
    pub target: usize,
    pub rules: Vec<String>,
    pub reason: Option<String>,
    /// Last day the marker holds, `YYYY-MM-DD`.
    pub until: Option<String>,
    pub status: SuppressionStatus,
    /// Why a marker was rejected.
    pub problem: Option<String>,
    /// Findings it suppressed (active markers only).
    pub findings: Vec<Finding>,
}

static MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"scoras-pqc:\s*ignore\[([^\]]*)\](.*)").expect("valid pattern"));
static REASON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\breason\s*=\s*"([^"]*)""#).expect("valid pattern"));
static UNTIL_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\buntil\s*=").expect("valid pattern"));
static UNTIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\buntil\s*=\s*"?(\d{4})-(\d{2})-(\d{2})"?(?:\s|$|\*/|-->)"#)
        .expect("valid pattern")
});

/// Comment openers a marker may follow, longest first. When nothing but the
/// opener precedes the marker, it stands on its own line.
const COMMENT_LEADERS: &[&str] = &[
    "<!--", "//!", "///", "//", "/*", "--", "#", "*", ";", "%", "'", "rem",
];

/// The comment opener right before a marker, if any.
fn leader(before: &str) -> Option<&'static str> {
    let b = before.trim_end().to_ascii_lowercase();
    COMMENT_LEADERS.iter().copied().find(|l| {
        b.ends_with(l)
            && (*l != "rem" || b.len() == 3 || b.as_bytes()[b.len() - 4].is_ascii_whitespace())
    })
}

/// Inline markers in a file's text, in line order. Expiry is decided later,
/// in [`apply`].
pub fn markers(rel: &str, text: &str) -> Vec<Suppression> {
    if !text.contains("scoras-pqc:") {
        return Vec::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(caps) = MARKER.captures(line) else {
            continue;
        };
        let start = caps.get(0).map_or(0, |m| m.start());
        let before = &line[..start];
        let Some(opener) = leader(before) else {
            continue;
        };
        let standalone = before.trim().len() == opener.len();
        let target = if standalone {
            lines
                .iter()
                .enumerate()
                .skip(i + 1)
                .find(|(_, l)| !l.trim().is_empty())
                .map_or(i + 1, |(j, _)| j + 1)
        } else {
            i + 1
        };
        let rules: Vec<String> = caps[1]
            .split(',')
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        let rest = &caps[2];
        let reason = REASON
            .captures(rest)
            .map(|c| c[1].trim().to_string())
            .filter(|r| !r.is_empty());
        let until = UNTIL
            .captures(rest)
            .and_then(|c| valid_date(&c[1], &c[2], &c[3]));
        let problem = if rules.is_empty() {
            Some("no rule id between the brackets".to_string())
        } else if let Some(bad) = rules.iter().find(|r| catalog::rule(r).is_none()) {
            Some(format!("unknown rule `{bad}`"))
        } else if reason.is_none() {
            Some("a non-empty reason=\"...\" is required".to_string())
        } else if UNTIL_KEY.is_match(rest) && until.is_none() {
            Some("until must be a valid date, YYYY-MM-DD".to_string())
        } else {
            None
        };
        out.push(Suppression {
            file: rel.to_string(),
            line: i + 1,
            target,
            rules,
            reason,
            until,
            status: if problem.is_some() {
                SuppressionStatus::Rejected
            } else {
                SuppressionStatus::Active
            },
            problem,
            findings: Vec::new(),
        });
    }
    out
}

fn valid_date(y: &str, m: &str, d: &str) -> Option<String> {
    let (y, m, d): (u32, u32, u32) = (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=days)
        .contains(&d)
        .then(|| format!("{y:04}-{m:02}-{d:02}"))
}

/// Mark expired markers (`until` before `today`, both `YYYY-MM-DD`) and move
/// the findings that active markers cover out of `findings`.
pub fn apply(findings: &mut Vec<Finding>, marks: &mut [Suppression], today: &str) {
    for mark in marks.iter_mut() {
        if mark.status != SuppressionStatus::Active {
            continue;
        }
        if mark.until.as_deref().is_some_and(|u| u < today) {
            mark.status = SuppressionStatus::Expired;
            continue;
        }
        let (taken, kept): (Vec<Finding>, Vec<Finding>) =
            std::mem::take(findings).into_iter().partition(|f| {
                f.file.as_deref() == Some(mark.file.as_str())
                    && f.line == Some(mark.target)
                    && mark.rules.contains(&f.rule)
            });
        *findings = kept;
        mark.findings = taken;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Severity};

    fn one(text: &str) -> Suppression {
        let m = markers("a.py", text);
        assert_eq!(m.len(), 1, "{text}");
        m.into_iter().next().unwrap()
    }

    #[test]
    fn marker_on_a_code_line_applies_to_that_line() {
        let m =
            one("x = 1\nh = md5(b)  # scoras-pqc: ignore[weak-hash] reason=\"cache key\"\ny = 2\n");
        assert_eq!((m.line, m.target), (2, 2));
        assert_eq!(m.rules, ["weak-hash"]);
        assert_eq!(m.reason.as_deref(), Some("cache key"));
        assert_eq!(m.status, SuppressionStatus::Active);
    }

    #[test]
    fn marker_on_its_own_line_applies_to_the_next_code_line() {
        for leader in ["#", "//", "/*", "--", "<!--", ";"] {
            let text = format!(
                "{leader} scoras-pqc: ignore[weak-hash,rsa] reason=\"legacy interop\" until=2999-12-31\n\n   \nk = md5(x)\n"
            );
            let m = one(&text);
            assert_eq!((m.line, m.target), (1, 4), "{leader}");
            assert_eq!(m.rules, ["weak-hash", "rsa"]);
            assert_eq!(m.until.as_deref(), Some("2999-12-31"));
            assert_eq!(m.status, SuppressionStatus::Active, "{leader}");
        }
    }

    #[test]
    fn invalid_markers_are_rejected_with_a_reason() {
        let cases = [
            ("# scoras-pqc: ignore[weak-hash]", "reason"),
            ("# scoras-pqc: ignore[weak-hash] reason=\"  \"", "reason"),
            ("# scoras-pqc: ignore[*] reason=\"all\"", "unknown rule `*`"),
            (
                "# scoras-pqc: ignore[no-such-rule] reason=\"x\"",
                "unknown rule",
            ),
            ("# scoras-pqc: ignore[] reason=\"x\"", "no rule id"),
            (
                "# scoras-pqc: ignore[weak-hash] reason=\"x\" until=2027-02-30",
                "until",
            ),
            (
                "# scoras-pqc: ignore[weak-hash] reason=\"x\" until=tomorrow",
                "until",
            ),
            (
                "# scoras-pqc: ignore[weak-hash] reason=\"x\" until=2027-6-30",
                "until",
            ),
        ];
        for (text, want) in cases {
            let m = one(text);
            assert_eq!(m.status, SuppressionStatus::Rejected, "{text}");
            assert!(
                m.problem.as_deref().unwrap().contains(want),
                "{text}: {:?}",
                m.problem
            );
        }
        // Closers after the date are fine.
        assert_eq!(
            one("/* scoras-pqc: ignore[weak-hash] reason=\"x\" until=2028-02-29*/").status,
            SuppressionStatus::Active
        );
    }

    #[test]
    fn apply_moves_covered_findings_only() {
        let finding = |rule: &str, line: usize| {
            let mut f = Finding::new(
                rule,
                Category::WeakAlgorithm,
                Severity::Medium,
                String::new(),
            );
            f.file = Some("a.py".into());
            f.line = Some(line);
            f.fingerprint = format!("{rule}-{line}");
            f
        };
        let text = concat!(
            "h = md5(a)  # scoras-pqc: ignore[weak-hash] reason=\"etag\"\n",
            "g = md5(b)  # scoras-pqc: ignore[weak-hash] reason=\"old\" until=2001-01-01\n",
            "k = md5(c)  # scoras-pqc: ignore[weak-hash]\n",
            "m = md5(d)  # scoras-pqc: ignore[rsa] reason=\"wrong rule\"\n",
        );
        let mut marks = markers("a.py", text);
        let mut findings: Vec<Finding> = (1..=4).map(|l| finding("weak-hash", l)).collect();
        apply(&mut findings, &mut marks, "2026-12-07");
        let statuses: Vec<_> = marks.iter().map(|m| m.status).collect();
        use SuppressionStatus::*;
        assert_eq!(statuses, [Active, Expired, Rejected, Active]);
        assert_eq!(marks[0].findings.len(), 1);
        assert_eq!(marks[0].findings[0].fingerprint, "weak-hash-1");
        assert!(marks[3].findings.is_empty());
        let left: Vec<usize> = findings.iter().filter_map(|f| f.line).collect();
        assert_eq!(left, [2, 3, 4]);
        // `until` is the last day the marker holds.
        let mut marks = markers(
            "a.py",
            "# scoras-pqc: ignore[weak-hash] reason=\"x\" until=2026-12-07\nh = md5(a)\n",
        );
        let mut findings = vec![finding("weak-hash", 2)];
        apply(&mut findings, &mut marks, "2026-12-07");
        assert!(findings.is_empty());
    }

    #[test]
    fn text_without_markers_is_cheap_and_empty() {
        assert!(markers("a.py", "h = md5(x)\n").is_empty());
        assert!(markers("a.py", "scoras-pqc: report only\n").is_empty());
    }

    #[test]
    fn prose_that_mentions_the_syntax_is_not_a_marker() {
        for text in [
            "/// Honour inline `scoras-pqc: ignore[...]` markers.\n",
            "note: \"Inline `scoras-pqc: ignore[rule-id]` comments.\"\n",
            "Write scoras-pqc: ignore[weak-hash] after a comment opener.\n",
            "lorem scoras-pqc: ignore[weak-hash] reason=\"x\"\n",
        ] {
            assert!(markers("a.rs", text).is_empty(), "{text}");
        }
        for text in [
            "//! scoras-pqc: ignore[weak-hash] reason=\"x\"\nh = md5(a)\n",
            "REM scoras-pqc: ignore[weak-hash] reason=\"x\"\nh = md5(a)\n",
            " * scoras-pqc: ignore[weak-hash] reason=\"x\"\nh = md5(a)\n",
        ] {
            assert_eq!(one(text).target, 2, "{text}");
        }
    }
}
