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
//! - a pattern finding about code whose match is inside a string depends on
//!   what the string is (see [`literal`]): a sentence or a regular expression
//!   is dropped like a comment; a name that nothing around it uses as a
//!   cryptographic parameter becomes inventory (severity `info`, confidence
//!   `low`); a parameter, a command or a directive is kept as it is;
//! - a weak hash named by an identifier that is not called (`md5=...`,
//!   `row.sha1`, `MD5 = 2`) is inventory as well: the name of a field or a
//!   variable that holds a digest is not the computation;
//! - every other pattern finding is kept as it is.
//!
//! Data files (JSON, YAML, TOML) have no calls to resolve; their tree says
//! what the comment or the value that holds a pattern match is (see
//! [`data`]), and the same merge applies.

pub mod data;
pub mod go;
pub mod javascript;
pub mod literal;
pub mod python;

use std::ops::{Range, RangeInclusive};

use tree_sitter::Node;

use super::rules::LINE_RULES;
use super::usage;
use super::walk::FileKind;
use crate::model::{Category, Confidence, Context, Detection, Finding, Severity, Usage};
use crate::{algorithms, catalog};
use literal::Role;

/// Files larger than this are left to the pattern rules.
pub const MAX_AST_BYTES: usize = 2 * 1024 * 1024;

/// What a syntax detector found in one file.
#[derive(Debug, Default)]
pub struct Analysis {
    /// Findings from calls to known cryptographic APIs.
    pub findings: Vec<Finding>,
    /// For each finding, the lines of its call (see [`call_lines`]).
    pub spans: Vec<RangeInclusive<usize>>,
    /// Byte ranges of the text that is not code: comments and docstrings.
    pub non_code: Vec<Range<usize>>,
    /// For each pattern match inside a string (by byte offset), what the
    /// string is to the code around it.
    pub literals: Vec<(usize, literal::Role)>,
}

impl Analysis {
    /// Add a finding with the lines of its call.
    pub(crate) fn push(&mut self, f: Finding, span: RangeInclusive<usize>) {
        self.findings.push(f);
        self.spans.push(span);
    }
}

/// Where a call is reported, 1-based: the line of the callee's last name,
/// where a pattern would match it (`.createHash` in a chain split over
/// lines), and the lines from the start of the call to the end of its first
/// argument, over which it takes over the pattern findings.
pub(crate) fn call_lines(
    call: Node<'_>,
    function: Node<'_>,
    args: Node<'_>,
) -> (usize, RangeInclusive<usize>) {
    let line = function.end_position().row + 1;
    let mut cursor = args.walk();
    let first_argument_end = args
        .named_children(&mut cursor)
        .find(|n| n.kind() != "comment")
        .map_or(line, |n| n.end_position().row + 1);
    let start = call.start_position().row + 1;
    (line, start..=line.max(first_argument_end))
}

/// A language-aware detector.
pub trait Detector: Sync {
    /// A cheap check: the file names a library this detector maps. A file
    /// that does not, and has no pattern finding a comment could explain, is
    /// not parsed.
    fn may_find(&self, text: &str) -> bool;

    /// Analyze one file. `matches` are the pattern matches about code (see
    /// [`pattern_offsets`]), to tell what the strings and the names that
    /// hold them are. `None` when the file does not parse cleanly: the
    /// pattern rules then apply alone.
    fn analyze(
        &self,
        rel: &str,
        text: &str,
        context: Context,
        matches: &Matches,
    ) -> Option<Analysis>;
}

/// Whether a text reads as a sentence, and not as embedded code, a command
/// line, a pattern or a short value.
pub(crate) fn reads_as_prose(text: &str) -> bool {
    literal::text_kind(text) == literal::TextKind::Prose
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
        "go" => Some(&go::Go),
        "js" | "mjs" | "cjs" | "jsx" => Some(&javascript::JAVASCRIPT),
        "ts" | "mts" | "cts" => Some(&javascript::TYPESCRIPT),
        "tsx" => Some(&javascript::TSX),
        _ => None,
    }
}

/// Where a call sits: the file, its line and the file's context.
pub(crate) struct Site<'a> {
    pub rel: &'a str,
    pub line_no: usize,
    pub line: &'a str,
    pub context: Context,
}

/// A finding from the tree, built as the pattern rules build theirs (same
/// evidence, so the same fingerprint), with confidence `high`. `algorithm` is
/// looked up in the catalog under the rule's primitive (any primitive for a
/// rule without one); `parameter` overrides the catalog's.
pub(crate) fn finding(
    rule: &str,
    algorithm: &str,
    parameter: Option<String>,
    site: &Site<'_>,
) -> Finding {
    let meta = catalog::expect(rule);
    let mut f = meta.finding(super::line_evidence(FileKind::Code, site.line));
    let resolved = match meta.primitive {
        Some(p) => algorithms::lookup(algorithm, p),
        None => algorithms::lookup_any(algorithm),
    };
    if let Some(r) = resolved {
        r.apply(&mut f);
    }
    if let (Some(p), Some(asset)) = (parameter, f.asset.as_mut()) {
        asset.parameter = Some(p);
    }
    f.confidence = Confidence::High;
    f.detection = Detection::Ast;
    f.file = Some(site.rel.to_string());
    f.line = Some(site.line_no);
    f.context = Some(site.context);
    f
}

/// A weak hash by the name an API takes (`md5`, `SHA-1`, `sha_1`).
pub(crate) fn weak_hash(name: &str) -> Option<&'static str> {
    match algorithms::normalize(name).as_str() {
        "md5" => Some("MD5"),
        "md4" => Some("MD4"),
        "sha1" => Some("SHA-1"),
        _ => None,
    }
}

/// A SHA-1 or SHA-2 hash as the catalog writes it (`sha256`, `SHA256` and
/// `SHA-256` are all `SHA-256`).
pub(crate) fn sha(name: &str) -> Option<&'static str> {
    Some(match algorithms::normalize(name).as_str() {
        "sha1" => "SHA-1",
        "sha224" => "SHA-224",
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        _ => return None,
    })
}

/// A named elliptic curve as the catalog writes it (`prime256v1`,
/// `SECP256R1`, `P-256` and `nistp256` are all `P-256`).
pub(crate) fn curve(name: &str) -> Option<&'static str> {
    Some(match algorithms::normalize(name).as_str() {
        "secp256r1" | "p256" | "nistp256" | "prime256v1" => "P-256",
        "secp384r1" | "p384" | "nistp384" => "P-384",
        "secp521r1" | "p521" | "nistp521" => "P-521",
        "secp256k1" => "secp256k1",
        _ => return None,
    })
}

/// The use of a weak hash: `non-security` when the call says so, or the line
/// or the function it is in reads as a checksum, which makes it inventory at
/// info severity, as the pattern rule does.
pub(crate) fn hash_usage(
    f: &mut Finding,
    declared_non_security: bool,
    line: &str,
    function: Option<&str>,
) {
    let u = if declared_non_security {
        Usage::NonSecurity
    } else {
        usage::classify_in(line, function)
    };
    f.usage = Some(u);
    if u == Usage::NonSecurity {
        f.severity = Severity::Info;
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

/// The group of a pattern that marks the name of the algorithm, where a
/// match starts before it: in `"weak_cipher": "... 3DES or RC4 ..."` the
/// match starts at `cipher`, in the key, and the name is in the sentence.
const ALGORITHM: &str = "alg";

/// A line can name an algorithm several times; this many are looked at.
const MAX_MATCHES_PER_LINE: usize = 8;

/// Where the pattern of `f`'s rule matches on its line, as byte offsets in
/// the file: the start of each match, or of the name of the algorithm in it
/// when the pattern marks one.
fn match_offsets(f: &Finding, text: &str, starts: &[usize]) -> Vec<usize> {
    let Some(start) = f.line.and_then(|n| starts.get(n - 1).copied()) else {
        return Vec::new();
    };
    let line = text[start..].lines().next().unwrap_or("");
    let Some(rule) = LINE_RULES.iter().find(|r| r.id == f.rule) else {
        return Vec::new();
    };
    rule.re
        .captures_iter(line)
        .take(MAX_MATCHES_PER_LINE)
        .filter_map(|c| c.name(ALGORITHM).or(c.get(0)))
        .map(|m| start + m.start())
        .collect()
}

/// Where the pattern rules about code matched in a file, as byte offsets.
#[derive(Debug, Default)]
pub struct Matches {
    /// Every match: what a string that holds one is decides the finding.
    pub all: Vec<usize>,
    /// The matches of the rules whose algorithm is common outside security
    /// (weak hashes). `md5` and `sha1` are everyday names of fields and
    /// variables that hold a digest, so for these a match in a name that is
    /// not called is inventory, not a use (see [`literal`]).
    pub names: Vec<usize>,
}

/// The matches of the pattern findings about code, for
/// [`Detector::analyze`].
pub fn pattern_offsets(text: &str, pattern: &[Finding]) -> Matches {
    let starts = line_starts(text);
    let mut out = Matches::default();
    for f in pattern.iter().filter(|f| about_code(f.category)) {
        let offsets = match_offsets(f, text, &starts);
        if LINE_RULES
            .iter()
            .any(|r| r.id == f.rule && r.classify_usage)
        {
            out.names.extend(&offsets);
        }
        out.all.extend(offsets);
    }
    out
}

/// Combine the pattern findings of one file with its syntax analysis.
pub fn merge(text: &str, pattern: &mut Vec<Finding>, analysis: Analysis) {
    let Analysis {
        findings,
        spans,
        non_code,
        literals,
    } = analysis;
    debug_assert_eq!(findings.len(), spans.len());
    // One finding per category and line, as the pattern rules do.
    let mut tree: Vec<(Finding, RangeInclusive<usize>)> = Vec::new();
    for (f, span) in findings.into_iter().zip(spans) {
        if !tree
            .iter()
            .any(|(t, _)| t.line == f.line && t.category == f.category)
        {
            tree.push((f, span));
        }
    }
    let starts = line_starts(text);
    // What a match is: text (a comment, a docstring, a sentence in a
    // string), a name in a string that nothing uses, or code.
    let role = |at: usize| {
        if non_code.iter().any(|r| r.contains(&at)) {
            return Role::Text;
        }
        literals
            .iter()
            .find(|(o, _)| *o == at)
            .map_or(Role::Use, |(_, r)| *r)
    };
    pattern.retain_mut(|f| {
        let replaced = f.line.is_some_and(|line| {
            tree.iter()
                .any(|(t, span)| t.category == f.category && span.contains(&line))
        });
        if replaced {
            return false;
        }
        if !about_code(f.category) {
            return true;
        }
        // The line counts for the strongest of its matches: one call next
        // to a comment that names the same algorithm is a use.
        match match_offsets(f, text, &starts).into_iter().map(role).max() {
            Some(Role::Text) => false,
            Some(Role::Name) => {
                if LINE_RULES
                    .iter()
                    .any(|r| r.id == f.rule && r.names_algorithm)
                {
                    f.severity = Severity::Info;
                    f.confidence = Confidence::Low;
                }
                true
            }
            Some(Role::Use) | None => true,
        }
    });
    pattern.extend(tree.into_iter().map(|(f, _)| f));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detectors_by_extension() {
        assert!(detector_for("src/app.py").is_some());
        assert!(detector_for("typings/app.PYI").is_some());
        assert!(detector_for("web/app.mjs").is_some());
        assert!(detector_for("web/app.tsx").is_some());
        assert!(detector_for("cmd/main.go").is_some());
        assert!(detector_for("src/app.rs").is_none());
        assert!(detector_for("Makefile").is_none());
    }

    #[test]
    fn names_as_the_catalog_writes_them() {
        assert_eq!(weak_hash("md5"), Some("MD5"));
        assert_eq!(weak_hash("SHA-1"), Some("SHA-1"));
        assert_eq!(weak_hash("sha_1"), Some("SHA-1"));
        assert_eq!(weak_hash("sha256"), None);
        assert_eq!(curve("prime256v1"), Some("P-256"));
        assert_eq!(curve("SECP384R1"), Some("P-384"));
        assert_eq!(curve("P-521"), Some("P-521"));
        assert_eq!(curve("brainpoolP256r1"), None);
        assert_eq!(sha("SHA256"), Some("SHA-256"));
        assert_eq!(sha("sha-384"), Some("SHA-384"));
        assert_eq!(sha("md5"), None);
    }

    #[test]
    fn line_starts_are_byte_offsets() {
        assert_eq!(line_starts("a\nbc\n\nd"), [0, 2, 5, 6]);
    }
}
