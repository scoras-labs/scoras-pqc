// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Detection from syntax trees (tree-sitter), the primary level for the
//! languages it supports. The pattern rules ([`super::rules`]) stay as the
//! fallback: for other languages, for files that do not parse, and for what
//! the trees do not cover (secrets, configuration, unknown libraries).
//!
//! For a file that parses, [`merge`] combines the two levels:
//!
//! - a finding from the tree (a call to a known cryptographic API, resolved
//!   through the file's imports) replaces the pattern finding of the same
//!   category on the same line. It has confidence `high`, detection `ast`,
//!   and the literal parameters of the call (key size, curve, mode);
//! - a pattern finding about code (algorithms, modes, randomness, TLS
//!   settings, post-quantum names) whose match is inside a comment or a
//!   docstring is dropped: naming an algorithm there is not using it.
//!   Secrets are kept wherever they are;
//! - every other pattern finding is kept as it is.

pub mod python;

use std::ops::Range;

use super::rules::LINE_RULES;
use crate::model::{Category, Context, Finding};

/// Files larger than this are left to the pattern rules.
pub const MAX_AST_BYTES: usize = 2 * 1024 * 1024;

/// What a syntax detector found in one file.
#[derive(Debug, Default)]
pub struct Analysis {
    /// Findings from calls to known cryptographic APIs.
    pub findings: Vec<Finding>,
    /// Byte ranges of the text that is not code: comments and docstrings.
    pub non_code: Vec<Range<usize>>,
}

/// A language-aware detector.
pub trait Detector: Sync {
    /// A cheap check: the file names a library this detector maps. A file
    /// that does not, and has no pattern finding a comment could explain, is
    /// not parsed.
    fn may_find(&self, text: &str) -> bool;

    /// Analyze one file. `None` when the file does not parse cleanly: the
    /// pattern rules then apply alone.
    fn analyze(&self, rel: &str, text: &str, context: Context) -> Option<Analysis>;
}

/// Whether to parse a file whose pattern findings are `found`.
pub fn worth_parsing(detector: &dyn Detector, text: &str, found: &[Finding]) -> bool {
    text.len() <= MAX_AST_BYTES
        && (found.iter().any(|f| about_code(f.category)) || detector.may_find(text))
}

/// The syntax detector for a file, by extension.
pub fn detector_for(rel: &str) -> Option<&'static dyn Detector> {
    let ext = rel.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    match ext.as_str() {
        "py" | "pyi" => Some(&python::Python),
        _ => None,
    }
}

/// Categories of findings about code, which a comment cannot carry.
fn about_code(c: Category) -> bool {
    matches!(
        c,
        Category::QuantumVulnerable
            | Category::WeakAlgorithm
            | Category::UnauthenticatedCipher
            | Category::WeakRandomness
            | Category::TlsConfig
            | Category::PqcSignal
    )
}

/// Byte offset of the start of each line (1-based line `n` at index `n - 1`).
fn line_starts(text: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(text.match_indices('\n').map(|(i, _)| i + 1))
        .collect()
}

/// Where the pattern of `f`'s rule matches in the file, as a byte offset.
fn match_offset(f: &Finding, text: &str, starts: &[usize]) -> Option<usize> {
    let line_no = f.line?;
    let start = *starts.get(line_no - 1)?;
    let line = text[start..].lines().next().unwrap_or("");
    let rule = LINE_RULES.iter().find(|r| r.id == f.rule)?;
    Some(start + rule.re.find(line)?.start())
}

/// Combine the pattern findings of one file with its syntax analysis.
pub fn merge(text: &str, pattern: &mut Vec<Finding>, analysis: Analysis) {
    let starts = line_starts(text);
    let in_non_code = |at: usize| analysis.non_code.iter().any(|r| r.contains(&at));
    pattern.retain(|f| {
        if analysis
            .findings
            .iter()
            .any(|a| a.line == f.line && a.category == f.category)
        {
            return false;
        }
        !(about_code(f.category) && match_offset(f, text, &starts).is_some_and(in_non_code))
    });
    pattern.extend(analysis.findings);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detectors_by_extension() {
        assert!(detector_for("src/app.py").is_some());
        assert!(detector_for("typings/app.PYI").is_some());
        assert!(detector_for("src/app.rs").is_none());
        assert!(detector_for("Makefile").is_none());
    }

    #[test]
    fn line_starts_are_byte_offsets() {
        assert_eq!(line_starts("a\nbc\n\nd"), [0, 2, 5, 6]);
    }
}
