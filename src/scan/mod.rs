// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Static inventory engine behind `scoras-pqc scan`: rule catalog, tree walk,
//! whole-file rules and secret redaction. Read-only and offline: it never
//! modifies the target and never opens a network connection.

pub mod ast;
pub mod cfg_test;
mod comments;
pub mod conf;
mod enclosing;
pub mod file_rules;
pub mod keyfile;
pub mod redact;
pub mod rules;
pub mod suppress;
pub mod usage;
pub mod walk;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::model::{Category, Context, Finding, Severity, Usage};
use crate::{algorithms, catalog};
use rules::LINE_RULES;
use walk::{Candidate, FileKind};

/// Lines longer than this are skipped (minified code, embedded blobs).
pub const MAX_LINE_BYTES: usize = 2_000;

/// Options for one scan.
pub struct ScanOptions<'a> {
    /// Paths (relative to the root, `/`-separated) pruned from the walk,
    /// such as the report output directory.
    pub skip_rel: Vec<String>,
    /// Decides from a relative path whether a file is scanned at all.
    pub keep_path: &'a (dyn Fn(&str) -> bool + Sync),
    /// Worker threads; 0 means "number of CPUs".
    pub threads: usize,
    /// Apply `.gitignore` files inside a Git repository (see `walk`).
    pub gitignore: bool,
    /// Context set by the user for a relative path (configuration file);
    /// `None` leaves it to the path and the content.
    pub context_for: &'a (dyn Fn(&str) -> Option<Context> + Sync),
    /// Honour inline `scoras-pqc: ignore[...]` markers (see `suppress`).
    pub suppressions: bool,
}

impl Default for ScanOptions<'_> {
    fn default() -> Self {
        Self {
            skip_rel: Vec::new(),
            keep_path: &|_| true,
            threads: 0,
            gitignore: true,
            context_for: &|_| None,
            suppressions: true,
        }
    }
}

/// Result of a scan.
#[derive(Debug)]
pub struct ScanResult {
    pub root: PathBuf,
    pub files_scanned: usize,
    /// Files skipped as too large, unreadable or binary.
    pub files_skipped: usize,
    /// Files excluded by `keep_path` (ignore-file globs); never read.
    pub files_ignored: usize,
    /// Whether `.gitignore` files took part in the walk.
    pub gitignore: Gitignore,
    /// Inline markers found, in file and line order, with the findings the
    /// active ones suppressed (no longer in `findings`).
    pub suppressions: Vec<suppress::Suppression>,
    pub findings: Vec<Finding>,
    pub duration: Duration,
}

/// How `.gitignore` files took part in a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gitignore {
    /// The root is inside a Git repository and `.gitignore` was applied.
    Applied,
    /// The root is not inside a Git repository, so `.gitignore` has no
    /// effect (as in Git).
    NoRepository,
    /// Turned off (`--no-gitignore`).
    Disabled,
}

/// Errors that stop a scan before it starts.
#[derive(Debug)]
pub enum ScanError {
    RootNotFound(PathBuf),
    RootNotDirectory(PathBuf),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootNotFound(p) => write!(f, "scan root not found: {}", p.display()),
            Self::RootNotDirectory(p) => write!(f, "scan root is not a directory: {}", p.display()),
        }
    }
}

impl std::error::Error for ScanError {}

/// Scan a directory tree. Read-only and offline.
pub fn scan(root: &Path, opts: &ScanOptions<'_>) -> Result<ScanResult, ScanError> {
    let started = Instant::now();
    if !root.exists() {
        return Err(ScanError::RootNotFound(root.to_path_buf()));
    }
    if !root.is_dir() {
        return Err(ScanError::RootNotDirectory(root.to_path_buf()));
    }
    let ignored = AtomicUsize::new(0);
    let keep = |rel: &str| {
        let k = (opts.keep_path)(rel);
        if !k {
            ignored.fetch_add(1, Ordering::Relaxed);
        }
        k
    };
    let (candidates, walk_skipped) = walk::collect(
        root,
        &opts.skip_rel,
        &keep,
        opts.context_for,
        opts.gitignore,
    );

    let threads = match opts.threads {
        0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
        n => n,
    }
    .min(candidates.len().max(1));

    let next = AtomicUsize::new(0);
    let skipped = AtomicUsize::new(walk_skipped);
    let scanned = AtomicUsize::new(0);
    let collected: Mutex<Vec<Finding>> = Mutex::new(Vec::new());
    let marks: Mutex<Vec<suppress::Suppression>> = Mutex::new(Vec::new());

    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut local = Vec::new();
                let mut local_marks = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(c) = candidates.get(i) else { break };
                    match std::fs::read(&c.path) {
                        Ok(bytes) if crate::baseline::is_baseline(&bytes) => {}
                        Ok(bytes)
                            if c.kind == FileKind::Keys && keyfile::looks_like_der(&bytes) =>
                        {
                            scanned.fetch_add(1, Ordering::Relaxed);
                            keyfile::scan_der(c, &bytes, &mut local);
                        }
                        Ok(bytes) if !is_binary(&bytes) => {
                            scanned.fetch_add(1, Ordering::Relaxed);
                            let text = String::from_utf8_lossy(&bytes);
                            scan_text(c, &text, &mut local);
                            if opts.suppressions {
                                local_marks.extend(suppress::markers(&c.rel, &text));
                            }
                        }
                        _ => {
                            skipped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                collected
                    .lock()
                    .expect("findings lock poisoned")
                    .extend(local);
                marks
                    .lock()
                    .expect("markers lock poisoned")
                    .extend(local_marks);
            });
        }
    });

    let mut findings = collected.into_inner().expect("findings lock poisoned");
    // Fingerprints first, over every finding, so that adding or removing a
    // suppression never changes the identity of the others.
    crate::fingerprint::assign(&mut findings);
    let mut suppressions = marks.into_inner().expect("markers lock poisoned");
    suppressions.sort_by(|a, b| (&a.file, a.line).cmp(&(&b.file, b.line)));
    suppress::apply(&mut findings, &mut suppressions, &crate::clock::today());
    sort_findings(&mut findings);
    Ok(ScanResult {
        root: root.to_path_buf(),
        files_scanned: scanned.into_inner(),
        files_skipped: skipped.into_inner(),
        files_ignored: ignored.into_inner(),
        gitignore: match (opts.gitignore, walk::in_git_repository(root)) {
            (false, _) => Gitignore::Disabled,
            (true, true) => Gitignore::Applied,
            (true, false) => Gitignore::NoRepository,
        },
        suppressions,
        findings,
        duration: started.elapsed(),
    })
}

/// A generator that is not cryptographic, called in a function whose name
/// says it makes a secret (`reset_code()`, `newSessionId()`), on a line
/// that does not say so itself: `weak-randomness`, as when the line does.
fn weak_randomness_by_function(
    c: &Candidate,
    context: Context,
    test_lines: &[(usize, usize)],
    text: &str,
    first: usize,
    out: &mut Vec<Finding>,
) {
    const RULE: &str = "weak-randomness";
    if c.kind != FileKind::Code
        || !rules::NON_CRYPTO_RNG_HINT.is_match(text)
        || !rules::NON_CRYPTO_RNG_CALL.is_match(text)
    {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    let comments = comments::any_style_for(&c.rel)
        .map(|style| comments::spans(text, style))
        .unwrap_or_default();
    let mut reported: Vec<usize> = out[first..]
        .iter()
        .filter(|f| f.rule == RULE)
        .filter_map(|f| f.line)
        .collect();
    for m in rules::NON_CRYPTO_RNG_CALL.find_iter(text) {
        let n = text[..m.start()].matches('\n').count() + 1;
        let Some(line) = lines.get(n - 1) else {
            continue;
        };
        if reported.contains(&n)
            || line.len() > MAX_LINE_BYTES
            || comments.iter().any(|r| r.contains(&m.start()))
        {
            continue;
        }
        // A call, not the name of the generator in a sentence; and not a
        // draw compared with a probability (`random.random() < 0.1`).
        let after = &text[m.end()..];
        let called = m.as_str().ends_with(['(', ')'])
            || after.starts_with('(')
            || m.as_str().eq_ignore_ascii_case("SHA1PRNG")
            || rules::names_a_generator(m.as_str());
        let compared = after
            .trim_start_matches(['(', ')', ' '])
            .starts_with(['<', '>']);
        if !called || compared {
            continue;
        }
        if !enclosing::function_at(&c.rel, &lines, n).is_some_and(rules::makes_a_secret) {
            continue;
        }
        reported.push(n);
        let mut f = catalog::expect(RULE).finding(line_evidence(c.kind, line));
        f.file = Some(c.rel.clone());
        f.line = Some(n);
        f.context = Some(if cfg_test::contains(test_lines, n) {
            Context::Test
        } else {
            context
        });
        out.push(f);
    }
}

/// The trust of a server accepted with nothing in the file that evaluates
/// it or looks at its certificates (Swift and Objective-C):
///
/// ```text
/// completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
/// ```
///
/// The same line is right after `SecTrustEvaluateWithError`, or after a
/// comparison of the certificate with a pin, so the file is read for them.
fn trust_accepted_unseen(
    c: &Candidate,
    context: Context,
    test_lines: &[(usize, usize)],
    text: &str,
    first: usize,
    out: &mut Vec<Finding>,
) {
    const ACCEPTS: [&str; 2] = ["URLCredential(trust:", "credentialForTrust:"];
    const LOOKS: [&str; 2] = ["SecTrust", "SecCertificate"];
    if c.kind != FileKind::Code
        || !ACCEPTS.iter().any(|a| text.contains(a))
        || LOOKS.iter().any(|l| text.contains(l))
    {
        return;
    }
    const RULE: &str = "tls-verification-disabled";
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let n = i + 1;
        if line.len() > MAX_LINE_BYTES
            || trimmed.starts_with("//")
            || !ACCEPTS.iter().any(|a| line.contains(a))
            || out[first..]
                .iter()
                .any(|f| f.rule == RULE && f.line == Some(n))
        {
            continue;
        }
        let mut f = catalog::expect(RULE).finding(line_evidence(c.kind, line));
        f.file = Some(c.rel.clone());
        f.line = Some(n);
        f.context = Some(if cfg_test::contains(test_lines, n) {
            Context::Test
        } else {
            context
        });
        out.push(f);
    }
}

/// A private key made by a type that a Rust file imports from a crate of
/// one algorithm, on a line that does not say the algorithm:
///
/// ```text
/// use ed25519_dalek::SigningKey;
/// ...
/// SigningKey::generate(&mut OsRng)
/// ```
///
/// The import is reported by the name of the crate; this reports the call
/// on the type (`SigningKey::generate(`, `EphemeralSecret::random_from_rng(`)
/// with the rule of the crate.
fn keys_by_their_import(
    c: &Candidate,
    context: Context,
    test_lines: &[(usize, usize)],
    text: &str,
    first: usize,
    out: &mut Vec<Finding>,
) {
    if c.kind != FileKind::Code
        || !c.rel.ends_with(".rs")
        || !(text.contains("_dalek::") || text.contains("::ecdsa::") || text.contains("::ecdh::"))
    {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    // The names that the file imports, each with the rule of its crate.
    let mut imported: Vec<(&str, &'static str)> = Vec::new();
    for line in &lines {
        let Some(found) = rules::KEY_TYPE_IMPORT.captures(line) else {
            continue;
        };
        let agreement = found.name("kind").map_or_else(
            || found["crate"].starts_with("x25519"),
            |kind| kind.as_str() == "ecdh",
        );
        let rule = if agreement {
            "ecdh-dh"
        } else {
            "ecdsa-eddsa-dsa"
        };
        let names = found.name("names").map_or("", |m| m.as_str());
        for name in names.trim_matches(['{', '}']).split(',') {
            // `SigningKey as Key` is known by its new name.
            let known = name.rsplit(" as ").next().unwrap_or(name).trim();
            let original = name.split(" as ").next().unwrap_or(name).trim();
            if rules::KEY_TYPES.contains(&original) {
                imported.push((known, rule));
            }
        }
    }
    if imported.is_empty() {
        return;
    }
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if line.len() > MAX_LINE_BYTES || trimmed.starts_with("//") || trimmed.starts_with("use ") {
            continue;
        }
        let n = i + 1;
        for (name, rule) in &imported {
            let called = line.match_indices(name).any(|(at, _)| {
                let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
                !line[..at].ends_with(word)
                    && line[at + name.len()..]
                        .strip_prefix("::")
                        .is_some_and(|rest| rest.trim_start_matches(word).starts_with('('))
            });
            if !called
                || out[first..]
                    .iter()
                    .any(|f| f.rule == *rule && f.line == Some(n))
            {
                continue;
            }
            let mut f = catalog::expect(rule).finding(line_evidence(c.kind, line));
            f.file = Some(c.rel.clone());
            f.line = Some(n);
            f.context = Some(if cfg_test::contains(test_lines, n) {
                Context::Test
            } else {
                context
            });
            out.push(f);
        }
    }
}

/// The most lines on each side of a call that are read as its block.
const MAX_LINES_OF_A_BLOCK: usize = 8;

/// The lines next to line `i` (0-based) that are in its block: the ones
/// before and after it that are not indented less.
fn block_around(lines: &[&str], i: usize) -> std::ops::Range<usize> {
    let width = |line: &str| line.len() - line.trim_start().len();
    let level = width(lines[i]);
    let inside = |line: &str| line.trim().is_empty() || width(line) >= level;
    let before = lines[..i]
        .iter()
        .rev()
        .take(MAX_LINES_OF_A_BLOCK)
        .take_while(|line| inside(line))
        .count();
    let after = lines[i + 1..]
        .iter()
        .take(MAX_LINES_OF_A_BLOCK)
        .take_while(|line| inside(line))
        .count();
    i - before..i + 1 + after
}

/// True when the line moves a slice on to its next block:
/// `src = src[size:]`.
fn moves_on(line: &str, name: &str) -> bool {
    line.split_once('=')
        .is_some_and(|(left, right)| mentions(left, name) && right.contains(&format!("{name}[")))
}

/// `ecb-mode` written by hand: a block cipher called on each block of a
/// message, with nothing that chains one block to the next.
///
/// ```text
/// for block in blocks.iter_mut() {          // Rust
///     cipher.encrypt_block(block);
/// }
/// cipher.encrypt_blocks(blocks);
///
/// block.Encrypt(out[i:], padded[i:])        // Go, which has no ECB mode
///
/// block.Encrypt(dst, src[:size])
/// src = src[size:]
/// dst = dst[size:]
/// ```
///
/// One block given to the cipher outside a loop is a building block of
/// something else, and so is a call with an XOR in the lines of its block:
/// a chained mode, a counter mode or a MAC written by hand. Neither is
/// reported here.
fn ecb_by_hand(
    c: &Candidate,
    context: Context,
    test_lines: &[(usize, usize)],
    text: &str,
    first: usize,
    out: &mut Vec<Finding>,
) {
    const RULE: &str = "ecb-mode";
    let go = c.rel.ends_with(".go");
    let hint = if go {
        text.contains(".Encrypt(") || text.contains(".Decrypt(")
    } else {
        c.rel.ends_with(".rs") && text.contains("crypt_block")
    };
    if c.kind != FileKind::Code || !hint {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("crypt(") && !line.contains("crypt_block")
            || line.len() > MAX_LINE_BYTES
            || line.trim_start().starts_with("//")
        {
            continue;
        }
        let Some(found) = rules::BLOCK_ALONE.captures(line) else {
            continue;
        };
        let block = block_around(&lines, i);
        let name = |group: &str| found.name(group).map(|m| m.as_str().trim());
        let each_block_alone = match (name("block"), name("dst"), name("src")) {
            // Rust: the block that a loop draws, on one of the lines above.
            (Some(drawn), ..) => {
                !go && lines[..i].iter().rev().take(3).any(|above| {
                    above
                        .trim_start()
                        .strip_prefix("for ")
                        .and_then(|rest| rest.split(" in ").next())
                        .is_some_and(|names| mentions(names, drawn))
                })
            }
            // Go: the same place of two slices, or two slices that move on.
            (None, Some(dst), Some(src)) => {
                let same_place = name("to")
                    .zip(name("of"))
                    .is_some_and(|(to, of)| to == of && to.contains(|ch: char| ch.is_alphabetic()));
                let later = &lines[i + 1..block.end];
                let moves = |name: &str| later.iter().any(|l| moves_on(l, name));
                go && (same_place || (moves(dst) && moves(src)))
            }
            _ => !go && found.name("many").is_some(),
        };
        let chained = lines[block]
            .iter()
            .any(|l| l.contains('^') || l.to_ascii_lowercase().contains("xor"));
        let n = i + 1;
        if !each_block_alone
            || chained
            || out[first..]
                .iter()
                .any(|f| f.rule == RULE && f.line == Some(n))
        {
            continue;
        }
        let mut f = catalog::expect(RULE).finding(line_evidence(c.kind, line));
        f.file = Some(c.rel.clone());
        f.line = Some(n);
        f.context = Some(if cfg_test::contains(test_lines, n) {
            Context::Test
        } else {
            context
        });
        out.push(f);
    }
}

/// A weak hash whose line and whose function do not say what it is for, in
/// a file named for a checksum or a cache (`cache.py`, `Checksums.java`,
/// `etag.go`): a non-security use. The name of the file counts only where
/// the name of the function says nothing of its own (`get`, `md5Hex`): a
/// hash in `link_code()` of the same file stays unknown.
fn weak_hash_by_file(c: &Candidate, text: &str, found: &mut [Finding]) {
    let open = |f: &Finding| f.usage == Some(Usage::Unknown) && f.line.is_some();
    if !found.iter().any(open) || !usage::file_names_the_use(&c.rel) {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    for f in found.iter_mut().filter(|f| open(f)) {
        let Some(n) = f.line else { continue };
        if enclosing::function_of(&c.rel, &lines, n).is_none_or(usage::says_nothing) {
            f.usage = Some(Usage::NonSecurity);
            f.severity = Severity::Info;
        }
    }
}

/// The most lines after a buffer of zeros in which its first use is looked
/// for.
const MAX_LINES_TO_FIRST_USE: usize = 80;

/// True when `name` is on the line as a whole word.
fn mentions(line: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(name)
        .any(|(at, _)| !line[..at].ends_with(word) && !line[at + name.len()..].starts_with(word))
}

/// `hardcoded-key-bytes` for an IV or a nonce of zeros: a buffer that the
/// language fills with zeros (`nonce := make([]byte, 12)`,
/// `unsigned char iv[16] = {0};`) and that the cipher takes before anything
/// writes to it. The first line after it that has its name decides: a
/// call that fills the buffer, copies into it or counts in it is not the
/// cipher. The search stops where the block of the buffer ends.
fn zero_buffers_given_to_a_cipher(
    c: &Candidate,
    context: Context,
    test_lines: &[(usize, usize)],
    text: &str,
    first: usize,
    out: &mut Vec<Finding>,
) {
    const RULE: &str = "hardcoded-key-bytes";
    if c.kind != FileKind::Code || !rules::ZEROS_HINT.is_match(text) {
        return;
    }
    let indent = |line: &str| line.len() - line.trim_start().len();
    let comment = |line: &str| {
        let t = line.trim_start();
        t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*")
    };
    let lines: Vec<&str> = text.lines().collect();
    // The line of each hint, counted from the one before it.
    let (mut at, mut i) = (0, 0);
    let mut last = None;
    for hint in rules::ZEROS_HINT.find_iter(text) {
        i += text[at..hint.start()].matches('\n').count();
        at = hint.start();
        let Some(line) = lines.get(i).filter(|_| last != Some(i)) else {
            continue;
        };
        last = Some(i);
        if line.len() > MAX_LINE_BYTES || comment(line) {
            continue;
        }
        let Some(name) = rules::ZERO_BUFFER
            .captures(line)
            .and_then(|found| found.name("name"))
        else {
            continue;
        };
        let n = i + 1;
        let reported = out[first..].iter().any(|f| {
            f.line == Some(n)
                && matches!(f.category, Category::HardcodedKey | Category::SecretInTest)
        });
        if reported {
            continue;
        }
        let first_use = lines[n..]
            .iter()
            .enumerate()
            .take(MAX_LINES_TO_FIRST_USE)
            .take_while(|(_, later)| later.trim().is_empty() || indent(later) >= indent(line))
            .find(|(_, later)| !comment(later) && mentions(later, name.as_str()));
        let Some((after, _)) = first_use.filter(|(_, later)| rules::takes_an_iv(later)) else {
            continue;
        };
        // A MAC built on a block cipher starts from an IV of zeros.
        if enclosing::function_of(&c.rel, &lines, n + after + 1).is_some_and(rules::computes_a_mac)
        {
            continue;
        }
        let meta = catalog::expect(RULE);
        let mut f = meta.finding(line_evidence(c.kind, line));
        let in_test = cfg_test::contains(test_lines, n) || context == Context::Test;
        if in_test {
            f.category = Category::SecretInTest;
            f.severity = Severity::Low;
        }
        f.file = Some(c.rel.clone());
        f.line = Some(n);
        f.context = Some(if in_test { Context::Test } else { context });
        out.push(f);
    }
}

/// A NUL byte in the first 8 KiB marks a binary file.
fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|&b| b == 0)
}

/// Apply every rule to one file's text.
pub fn scan_text(c: &Candidate, text: &str, out: &mut Vec<Finding>) {
    if c.kind == FileKind::Keys {
        keyfile::scan_key_text(c, text, out);
        return;
    }
    // The path decides the context; a production file can still be generated
    // (header comment) or hold Rust test items (`#[cfg(test)]`), unless the
    // user fixed its context.
    let mut context = c.context;
    let refine = context == Context::Production && !c.context_fixed;
    if refine && walk::has_generated_header(text) {
        context = Context::Generated;
    }
    let test_lines = if refine && context == Context::Production && c.rel.ends_with(".rs") {
        cfg_test::test_line_ranges(text)
    } else {
        Vec::new()
    };
    let first = out.len();
    let mut minified = false;
    for (n, line) in text.lines().enumerate() {
        if line.len() > MAX_LINE_BYTES {
            minified = true;
            continue;
        }
        let line_no = n + 1;
        let line_context = if cfg_test::contains(&test_lines, line_no) {
            Context::Test
        } else {
            context
        };
        // A value that goes on over the next lines is read whole by the
        // rules that are about it. `line` is a part of `text`.
        let after = line.as_ptr() as usize - text.as_ptr() as usize + line.len();
        let value = rules::continued(line, &text[after..]);
        scan_line(c, line_context, line_no, line, value.as_ref(), out);
    }
    weak_randomness_by_function(c, context, &test_lines, text, first, out);
    zero_buffers_given_to_a_cipher(c, context, &test_lines, text, first, out);
    ecb_by_hand(c, context, &test_lines, text, first, out);
    keys_by_their_import(c, context, &test_lines, text, first, out);
    trust_accepted_unseen(c, context, &test_lines, text, first, out);
    // A language with a syntax detector: calls resolved from the tree take
    // over the pattern findings on their line, and names in comments drop.
    // Minified files (a line the patterns skip) are not parsed: the tree
    // would cost memory for lines no rule reads.
    if c.kind == FileKind::Code
        && !minified
        && let Some(detector) = ast::detector_for(&c.rel)
        && ast::worth_parsing(detector, text, &out[first..])
        && let Some(analysis) = detector.analyze(
            &c.rel,
            text,
            context,
            &ast::pattern_offsets(text, &out[first..]),
        )
    {
        let mut found = out.split_off(first);
        ast::merge(text, &mut found, analysis);
        out.append(&mut found);
    }
    // A data file (JSON, YAML, TOML): the keys above a value say whether an
    // algorithm name in it is a setting or text. A long line (a paragraph
    // of documentation in one value) is common in these files, so it does
    // not rule out the tree, as it does for code.
    if c.kind == FileKind::Config
        && text.len() <= ast::MAX_AST_BYTES
        && let Some(format) = ast::data::format_for(&c.rel)
    {
        let offsets = ast::pattern_offsets(text, &out[first..]).all;
        if !offsets.is_empty()
            && let Some(literals) = ast::data::roles(format, text, &offsets)
        {
            let mut found = out.split_off(first);
            let analysis = ast::Analysis {
                literals,
                ..ast::Analysis::default()
            };
            ast::merge(text, &mut found, analysis);
            out.append(&mut found);
        }
    }
    // A file of translations holds the texts of an interface: naming an
    // algorithm there is not using it, in a key (`"card.md5"`) as in a
    // value. Secrets are still looked for.
    if c.kind == FileKind::Config && walk::is_translation_path(&c.rel) && out.len() > first {
        let mut found = out.split_off(first);
        let whole = 0..text.len();
        let analysis = ast::Analysis {
            non_code: [whole].into(),
            ..ast::Analysis::default()
        };
        ast::merge(text, &mut found, analysis);
        out.append(&mut found);
    }
    // A language with no syntax tree here: its comment markers still say
    // what is a comment, and a name in a comment is not a use.
    // So do the strings on a line: a sentence that names an algorithm (the
    // text of an error), and a name that the code compares with a value
    // and refuses on the next line.
    if let Some(style) = comments::style_for(&c.rel)
        && let offsets = ast::pattern_offsets(text, &out[first..]).all
        && !offsets.is_empty()
    {
        let mut non_code = comments::spans(text, style);
        non_code.extend(comments::sentences(text, &offsets));
        non_code.extend(comments::refusals(text, &offsets));
        if !non_code.is_empty() {
            let mut found = out.split_off(first);
            let analysis = ast::Analysis {
                non_code,
                ..ast::Analysis::default()
            };
            ast::merge(text, &mut found, analysis);
            out.append(&mut found);
        }
    }
    // Keys and certificates written into the file: parsed findings take
    // over the pattern findings on their lines.
    if keyfile::may_hold_keys(c.kind, text) {
        let mut found = out.split_off(first);
        keyfile::merge_embedded(c, text, context, &mut found);
        out.append(&mut found);
    }
    // TLS directives of server configuration (nginx, Apache httpd,
    // HAProxy): what the directive decides takes over the patterns on its
    // lines.
    if c.kind == FileKind::Config && conf::may_configure_tls(text) {
        let mut found = out.split_off(first);
        conf::merge(c, text, context, &mut found);
        out.append(&mut found);
    }
    // A weak hash on a line that does not say what it is for: the function
    // it is in may (the section, in an INI file).
    enclosing::classify(&c.rel, text, &mut out[first..]);
    weak_hash_by_file(c, text, &mut out[first..]);
    // Whole-file heuristics are about claims in application code; test code
    // routinely names algorithms without calling them, so it is left out.
    if c.kind == FileKind::Code && context != Context::Test {
        let without_tests: String;
        let body = if test_lines.is_empty() {
            text
        } else {
            without_tests = text
                .lines()
                .enumerate()
                .map(|(n, l)| {
                    if cfg_test::contains(&test_lines, n + 1) {
                        ""
                    } else {
                        l
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            &without_tests
        };
        let mut has_fake_pqc = false;
        for (id, description) in file_rules::evaluate(&c.rel, body) {
            if id == "fake-pqc" {
                has_fake_pqc = true;
            }
            let mut f = catalog::expect(id).finding(description);
            f.file = Some(c.rel.clone());
            f.context = Some(context);
            out.push(f);
        }
        if has_fake_pqc {
            // A file flagged as a facade does not also count as post-quantum adoption.
            let mut tail = out.split_off(first);
            tail.retain(|f| f.rule != "pqc-adoption");
            out.append(&mut tail);
        }
    }
}

/// The evidence for a finding on `line`: the line itself, shortened, or with
/// the secret redacted when any secret rule matches it, so a non-secret rule
/// can never echo a secret that shares its line.
pub(crate) fn line_evidence(kind: FileKind, line: &str) -> String {
    evidence(kind, line, None)
}

/// The same when a secret may start on the line and go on over the next
/// ones: `hidden_from` is where it starts, and the line is hidden from
/// there to its end.
fn evidence(kind: FileKind, line: &str, hidden_from: Option<usize>) -> String {
    let secret_span = LINE_RULES
        .iter()
        .filter(|r| r.redact && r.scope.applies(kind))
        .filter_map(|r| r.secret_span(line))
        .chain(hidden_from.map(|start| (start, line.len())))
        .min();
    match secret_span {
        Some((s, e)) => redact::redact(line, s, e),
        None => redact::snippet(line),
    }
}

fn scan_line(
    c: &Candidate,
    context: Context,
    line_no: usize,
    line: &str,
    value: Option<&rules::Continued>,
    out: &mut Vec<Finding>,
) {
    /// Rules reported next to another finding of their category.
    const INDEPENDENT: &[&str] = &["pqc-blocked-by-config"];
    let mut seen: Vec<Category> = Vec::new();
    let mut independent: Vec<&str> = Vec::new();
    // Where a secret that goes on over the next lines starts on this one.
    let mut hidden_from: Option<usize> = None;
    let gated = rules::passes_some_gate(line, c.kind);
    for rule in LINE_RULES.iter() {
        if !rule.scope.applies(c.kind) {
            continue;
        }
        match value.filter(|v| v.read_by(rule.id)) {
            Some(v) => {
                let Some(secret) = rule.fires_over(line, &v.text) else {
                    continue;
                };
                // A secret that starts on this line is hidden from there
                // on; one on a later line leaves this line as it is.
                if rule.redact && secret < line.len() {
                    hidden_from = Some(hidden_from.map_or(secret, |h| h.min(secret)));
                }
            }
            None => {
                if (rule.gate.is_some() && !gated) || !rule.fires(line) {
                    continue;
                }
            }
        }
        let meta = catalog::expect(rule.id);
        let (mut category, mut severity) = (meta.category, meta.severity);
        if context == Context::Test && matches!(category, Category::Secret | Category::HardcodedKey)
        {
            category = Category::SecretInTest;
            severity = Severity::Low;
        }
        // One finding per category on a line, except for a rule that states
        // a fact of its own: a list of protocols can both enable a legacy
        // version and leave TLS 1.3 out.
        if INDEPENDENT.contains(&rule.id) {
            if independent.contains(&rule.id) {
                continue;
            }
            independent.push(rule.id);
        } else {
            if seen.contains(&category) {
                continue;
            }
            seen.push(category);
        }
        let mut f = meta.finding(evidence(c.kind, line, hidden_from));
        if rule.names_algorithm
            && let Some(m) = rule.re.find(line)
            && let Some(a) = algorithms::resolve_match(line, m.start(), m.end(), meta.primitive)
        {
            a.apply(&mut f);
        }
        f.category = category;
        f.severity = severity;
        if rule.classify_usage {
            let u = usage::classify(line);
            f.usage = Some(u);
            // A non-security use protects nothing: inventory, not a problem.
            if u == Usage::NonSecurity {
                f.severity = Severity::Info;
            }
        }
        f.file = Some(c.rel.clone());
        f.line = Some(line_no);
        f.context = Some(context);
        out.push(f);
    }
}

/// Deterministic report order: severity, then key establishment first
/// (harvest now, decrypt later), then category, location and rule.
pub fn sort_findings(findings: &mut [Finding]) {
    let cat_rank = |c: Category| Category::ALL.iter().position(|x| *x == c).unwrap_or(99);
    let kex = |id: &str| {
        if catalog::rule(id).is_some_and(|m| m.is_key_establishment()) {
            0
        } else {
            1
        }
    };
    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then(kex(&a.rule).cmp(&kex(&b.rule)))
            .then(cat_rank(a.category).cmp(&cat_rank(b.category)))
            .then(a.file.cmp(&b.file))
            .then(a.host.cmp(&b.host))
            .then(a.line.cmp(&b.line))
            .then(a.port.cmp(&b.port))
            .then(a.rule.cmp(&b.rule))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(rel: &str, kind: FileKind) -> Candidate {
        Candidate {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            kind,
            context: walk::path_context(rel),
            context_fixed: false,
        }
    }

    fn run(rel: &str, kind: FileKind, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        scan_text(&cand(rel, kind), text, &mut out);
        out
    }

    fn rules(f: &[Finding]) -> Vec<(&str, usize, crate::model::Detection)> {
        f.iter()
            .map(|f| (f.rule.as_str(), f.line.unwrap_or(0), f.detection))
            .collect()
    }

    #[test]
    fn python_calls_resolved_from_the_tree_replace_the_pattern() {
        use crate::model::{Confidence, Detection};
        let f = run(
            "src/keys.py",
            FileKind::Code,
            "from Crypto.PublicKey import RSA\nkey = RSA.generate(1024)\n",
        );
        assert_eq!(rules(&f), [("rsa", 2, Detection::Ast)]);
        assert_eq!(f[0].confidence, Confidence::High);
        let asset = f[0].asset.as_ref().unwrap();
        assert_eq!(asset.parameter.as_deref(), Some("RSA-1024"));
        assert_eq!(f[0].evidence, "key = RSA.generate(1024)");
    }

    #[test]
    fn python_comments_and_docstrings_are_not_uses() {
        let src = "\"\"\"Replaces the md5 digests of the old version.\"\"\"\nimport hashlib\n\n# was: hashlib.md5(body)\nh = hashlib.sha256(body)  # not sha1\n";
        assert!(run("src/digest.py", FileKind::Code, src).is_empty());
        // In a language without a syntax detector the comment markers say
        // what a comment is, and a string that reads as a sentence is text.
        assert!(run("src/digest.rb", FileKind::Code, src).is_empty());
        // A short value in a string is still a use there.
        let value = "digest = OpenSSL::Digest.new(\"md5\")\n";
        assert!(!run("src/digest.rb", FileKind::Code, value).is_empty());
    }

    #[test]
    fn names_in_sentences_and_regular_expressions_are_not_uses() {
        let src = "import logging\nimport re\n\nTOPIC = re.compile(r\"hybrid tls|x25519|ecdh\", re.I)\nlogging.info(\"The handshake still negotiates X25519 on this host\")\nNOTE = \"Signatures use Ed25519 on every release of this package\"\n";
        assert!(run("src/topics.py", FileKind::Code, src).is_empty());
        // The same lines in a language without a syntax detector keep the
        // pattern findings.
        assert!(!run("src/topics.rb", FileKind::Code, src).is_empty());
    }

    #[test]
    fn a_name_that_nothing_uses_is_inventory() {
        use crate::model::{Confidence, Detection};
        let f = run(
            "src/topics.py",
            FileKind::Code,
            "TOPICS = [\"ECDHE\", \"handshake\", \"draft\"]\n",
        );
        assert_eq!(rules(&f), [("ecdh-dh", 1, Detection::Pattern)]);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].confidence, Confidence::Low);
    }

    #[test]
    fn parameters_in_strings_are_uses() {
        use crate::model::{Confidence, Detection};
        let f = run(
            "src/kex.py",
            FileKind::Code,
            "KEX_ALGORITHMS = [\"curve25519-sha256\", \"ecdh-sha2-nistp256\"]\n",
        );
        // The methods are uses, and a list of them with no hybrid method,
        // given to a name that says key exchange, rules the hybrid out.
        assert_eq!(
            rules(&f),
            [
                ("ecdh-dh", 1, Detection::Pattern),
                ("pqc-blocked-by-config", 1, Detection::Pattern)
            ]
        );
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].confidence, Confidence::Medium);
        // A JOSE identifier is a parameter wherever it is written.
        let f = run(
            "src/auth.ts",
            FileKind::Code,
            "const accepted = ['RS256'];\n",
        );
        assert_eq!(rules(&f), [("ecdsa-eddsa-dsa", 1, Detection::Pattern)]);
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn a_call_next_to_text_about_it_is_a_use() {
        let f = run(
            "src/kex.js",
            FileKind::Code,
            "log('x25519 is the curve of this key exchange today'); const k = makeEcdh.createECDH(curve);\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn a_weak_hash_name_that_is_not_called_is_inventory() {
        use crate::model::{Confidence, Detection, Usage};
        // The name of an argument and of a field: no hash is computed here.
        let f = run(
            "src/store.py",
            FileKind::Code,
            "import hashlib\n\ndef put(store, body, digest):\n    return store.upload(body, md5=digest, size=store.md5_size)\n",
        );
        assert_eq!(rules(&f), [("weak-hash", 4, Detection::Pattern)]);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].confidence, Confidence::Low);
        // A call the tree does not resolve is still a use.
        let f = run(
            "src/store.py",
            FileKind::Code,
            "from vendor.digests import md5\n\ndef put(body):\n    return md5(body)\n",
        );
        assert!(f.iter().all(|f| f.severity == Severity::Medium), "{f:?}");
        assert_eq!(f.len(), 2);
        // The function says what a hash is for when the line does not.
        let f = run(
            "src/pages.py",
            FileKind::Code,
            "import hashlib\n\ndef cache_key(url):\n    return hashlib.sha1(url.encode()).hexdigest()\n\ndef build(url):\n    return hashlib.sha1(url.encode()).hexdigest()\n",
        );
        assert_eq!(
            f.iter()
                .map(|f| (f.line, f.usage, f.severity))
                .collect::<Vec<_>>(),
            [
                (Some(4), Some(Usage::NonSecurity), Severity::Info),
                (Some(7), Some(Usage::Unknown), Severity::Medium),
            ]
        );
    }

    #[test]
    fn data_files_are_read_by_key() {
        use crate::model::Confidence;
        // Text: a question, a description, a comment.
        let f = run(
            "evals/cases.json",
            FileKind::Config,
            "{\n  \"question\": \"How does X25519 compare with a lattice key exchange today?\",\n  \"keywords\": [\"X25519\", \"lattice\"]\n}\n",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].line, f[0].severity), (Some(3), Severity::Info));
        assert_eq!(f[0].confidence, Confidence::Low);
        let f = run(
            "deploy/values.yaml",
            FileKind::Config,
            "# TLSv1 was removed\nnotes: The old listener spoke TLSv1 to a few legacy clients\n",
        );
        assert!(f.is_empty(), "{f:?}");
        // Settings, commands and keys stay.
        let f = run(
            "deploy/values.yaml",
            FileKind::Config,
            "tls:\n  min: TLSv1\nsteps:\n  - run: openssl dgst -md5 release.tar\nSSLv3: true\n",
        );
        assert_eq!(
            rules(&f),
            [
                ("tls-legacy-version", 2, crate::model::Detection::Pattern),
                ("weak-hash", 4, crate::model::Detection::Pattern),
                ("tls-legacy-version", 5, crate::model::Detection::Pattern),
            ]
        );
        assert!(f.iter().all(|f| f.severity != Severity::Info));
    }

    #[test]
    fn data_files_keep_secrets_and_what_does_not_parse() {
        let f = run(
            "config/app.yaml",
            FileKind::Config,
            "description: The password of the service is rotated every single day\npassword: \"q81JmVb20pLx7Rk4TsWz\"\n",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule, "hardcoded-secret");
        // A template: the value is in a part of the file that does not parse.
        let f = run(
            "templates/app.json",
            FileKind::Config,
            "{\"note\": {{ text | default(\"the server speaks TLSv1 to the old clients\") }} }\n",
        );
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn python_secrets_in_comments_are_kept() {
        let f = run(
            "src/app.py",
            FileKind::Code,
            "import os\n# API_KEY = \"q81JmVb20pLx7Rk4TsW\"\n",
        );
        assert_eq!(
            rules(&f),
            [("hardcoded-secret", 2, crate::model::Detection::Pattern)]
        );
        assert!(!f[0].evidence.contains("q81JmVb20pLx7Rk4TsW"));
    }

    #[test]
    fn comments_are_not_uses_without_a_syntax_tree() {
        use crate::model::Detection::Pattern;
        // Rust: line, documentation and block comments.
        let rust = "// SHA-1 was the digest until 2.0.\n/// Notably, MD5 is not supported.\n/* ECDSA P-256\n   was dropped */\nlet h = Sha1::digest(data); // the legacy digest\n";
        assert_eq!(
            rules(&run("src/lib.rs", FileKind::Code, rust)),
            [("weak-hash", 5, Pattern)]
        );
        // Java: the lines of a documentation comment.
        let java = "/**\n * MD5 is not supported by this class.\n */\nclass A {\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n}\n";
        assert_eq!(
            rules(&run("src/A.java", FileKind::Code, java)),
            [("weak-hash", 5, Pattern)]
        );
        // C: a comment after the code, closed on the next line.
        let c = "int n; /* the RC4 state of the\n   old protocol */\nMD5(data, len, out);\n";
        assert_eq!(
            rules(&run("src/a.c", FileKind::Code, c)),
            [("weak-hash", 3, Pattern)]
        );
        // Shell and configuration: `#`, and `;` first on the line.
        let sh = "# The DSA host key and MD5 fingerprints are gone.\nmd5sum -c list.md5 # checks the download\n";
        assert_eq!(
            rules(&run("deploy.sh", FileKind::Code, sh)),
            [("weak-hash", 2, Pattern)]
        );
        let ini = "; sha1 was the default\n[digest]\nalgorithm = sha1\n";
        assert_eq!(
            rules(&run("app.ini", FileKind::Config, ini)),
            [("weak-hash", 3, Pattern)]
        );
        // A marker inside a string does not start a comment.
        let url = "String u = \"https://example.com/\" + md5(name);\n";
        assert_eq!(
            rules(&run("src/B.java", FileKind::Code, url)),
            [("weak-hash", 1, Pattern)]
        );
    }

    #[test]
    fn the_function_says_what_a_weak_hash_is_for_without_a_syntax_tree() {
        let usage = |rel: &str, kind, text: &str| -> Vec<(usize, Usage, Severity)> {
            run(rel, kind, text)
                .iter()
                .filter(|f| f.rule == "weak-hash")
                .map(|f| (f.line.unwrap(), f.usage.unwrap(), f.severity))
                .collect()
        };
        let java = "class H {\n    static byte[] fileChecksum(byte[] b) throws Exception {\n        return MessageDigest.getInstance(\"SHA-1\").digest(b);\n    }\n    static byte[] digestOf(byte[] b) throws Exception {\n        return MessageDigest.getInstance(\"SHA-1\").digest(b);\n    }\n}\n";
        assert_eq!(
            usage("src/H.java", FileKind::Code, java),
            [
                (3, Usage::NonSecurity, Severity::Info),
                (6, Usage::Unknown, Severity::Medium)
            ]
        );
        let c = "void cache_tag(const char *path, unsigned char *out) {\n    MD5((const unsigned char *)path, strlen(path), out);\n}\n";
        assert_eq!(
            usage("src/a.c", FileKind::Code, c),
            [(2, Usage::NonSecurity, Severity::Info)]
        );
        // A security word in the name of the function leaves the use open,
        // and one on the line decides.
        let rust = "fn sign_cache(body: &[u8]) -> String {\n    hex::encode(Md5::digest(body))\n}\nfn etag(password: &[u8]) -> String {\n    hex::encode(Md5::digest(password))\n}\n";
        assert_eq!(
            usage("src/a.rs", FileKind::Code, rust),
            [
                (2, Usage::Unknown, Severity::Medium),
                (5, Usage::Security, Severity::Medium)
            ]
        );
        // The section of an INI file.
        let ini = "[checksums]\nalgorithm = md5\n\n[passwords]\nalgorithm = md5\n";
        assert_eq!(
            usage("app.ini", FileKind::Config, ini),
            [
                (2, Usage::NonSecurity, Severity::Info),
                (5, Usage::Unknown, Severity::Medium)
            ]
        );
    }

    #[test]
    fn secrets_as_defaults_and_with_no_quotes_are_found_and_hidden() {
        let secrets = |rel: &str, kind: FileKind, text: &str| -> Vec<(String, usize, String)> {
            run(rel, kind, text)
                .into_iter()
                .filter(|f| f.category == Category::Secret)
                .map(|f| (f.rule, f.line.unwrap_or(0), f.evidence))
                .collect()
        };
        let py = "import os\n\nWEBHOOK_SECRET = os.environ.get(\"WEBHOOK_SECRET\", \"wh-4Qp2mXv9Lr4Kd8Ts1Zc6Bn3\")\nAPI_TOKEN = os.environ.get(\"API_TOKEN\", \"\")\n";
        assert_eq!(
            secrets("app/settings.py", FileKind::Code, py),
            [(
                "hardcoded-secret".to_string(),
                3,
                "WEBHOOK_SECRET = os.environ.get(\"WEBHOOK_SECRET\", [REDACTED]".to_string()
            )]
        );
        let js = "const SESSION_SECRET = process.env.SESSION_SECRET || \"fallback session secret 42\";\nconst key = process.env.API_KEY;\n";
        assert_eq!(
            secrets("src/server.js", FileKind::Code, js),
            [(
                "hardcoded-secret".to_string(),
                1,
                "const SESSION_SECRET = process.env.SESSION_SECRET || [REDACTED]".to_string()
            )]
        );
        let properties = "spring.datasource.username=ledger\nspring.datasource.password=ld-4Js5Kq7Zt2Lm9Xc4Vb6N\nserver.ssl.key-store-password=${KEYSTORE_PASSWORD}\n";
        assert_eq!(
            secrets(
                "src/main/resources/application.properties",
                FileKind::Config,
                properties
            ),
            [(
                "secret-in-config".to_string(),
                2,
                "spring.datasource.password= [REDACTED]".to_string()
            )]
        );
        let compose = "services:\n  app:\n    environment:\n      DATABASE_URL: postgres://app:pg-4Xc5Vb8Nf4Ht6Zk3@db:5432/app\n      SMTP_PASSWORD: ${SMTP_PASSWORD}\n";
        assert_eq!(
            secrets("deploy/docker-compose.yml", FileKind::Config, compose),
            [(
                "secret-in-config".to_string(),
                4,
                "DATABASE_URL: postgres://app: [REDACTED]".to_string()
            )]
        );
        // A reference to a variable is not a value.
        let terraform = "module \"database\" {\n  source   = \"./modules/database\"\n  password = var.db_password\n}\n";
        assert!(secrets("infra/main.tf", FileKind::Config, terraform).is_empty());
    }

    #[test]
    fn weak_randomness_from_the_name_of_the_function() {
        let lines = |rel: &str, text: &str| -> Vec<usize> {
            run(rel, FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == "weak-randomness")
                .map(|f| f.line.unwrap())
                .collect()
        };
        let py = "import random\n\ndef generate_password(n):\n    alphabet = string.ascii_letters\n    return ''.join(random.choice(alphabet) for _ in range(n))\n\ndef retry_delay(attempt):\n    return random.uniform(0, 2 ** attempt) + random.random()\n";
        assert_eq!(lines("app/a.py", py), [5]);
        let ts = "export function newSessionId(): string {\n  return Math.random().toString(36).slice(2);\n}\nexport function randomColor(): number {\n  return Math.random() * 0xffffff;\n}\n";
        assert_eq!(lines("src/a.ts", ts), [2]);
        let java = "class K {\n    static String newResetCode() {\n        Random random = new Random();\n        return Long.toHexString(random.nextLong());\n    }\n    static int retryDelay() {\n        return new Random().nextInt(500);\n    }\n}\n";
        assert_eq!(lines("src/K.java", java), [3]);
        let c = "int new_nonce(void) {\n    srand(time(NULL));\n    return rand();\n}\nint blink(void) {\n    return 200 + rand() % 100;\n}\n";
        assert_eq!(lines("src/a.c", c), [2, 3]);
        let go = "func InviteCode() string {\n\tcode := make([]byte, 10)\n\tfor i := range code {\n\t\tcode[i] = letters[rand.Intn(len(letters))]\n\t}\n\treturn string(code)\n}\n";
        assert_eq!(lines("internal/a.go", go), [4]);
        // The name of the generator in a sentence, a comment, and a draw
        // compared with a probability.
        let quiet = "def generate_token(n):\n    \"\"\"SystemRandom is used instead of the default random.choice method.\"\"\"\n    # was: random.choice(chars)\n    if random.random() < 0.01:\n        log()\n    return secrets.token_urlsafe(n)\n";
        assert_eq!(lines("app/b.py", quiet), Vec::<usize>::new());
        // The line that says it is reported once.
        let once = "def reset_code():\n    token = random.getrandbits(128)\n    return token\n";
        assert_eq!(lines("app/c.py", once), [2]);
    }

    #[test]
    fn weak_randomness_in_a_function_on_one_line() {
        let lines = |rel: &str, text: &str| -> Vec<usize> {
            run(rel, FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == "weak-randomness")
                .map(|f| f.line.unwrap())
                .collect()
        };
        let kt = "fun inviteCode(): String = (1..8).map { ALPHABET[Random.nextInt(ALPHABET.length)] }.joinToString(\"\")\n\nfun <T> shuffledQueue(tickets: List<T>): List<T> = tickets.shuffled(Random(42))\n";
        assert_eq!(lines("src/Desk.kt", kt), [1]);
        let cs = "public static class Tokens\n{\n    public static string ResetCode() => Random.Shared.Next(100000, 1000000).ToString();\n\n    public static TimeSpan RetryDelay(int attempt) =>\n        TimeSpan.FromMilliseconds(100 + Random.Shared.Next(250));\n}\n";
        assert_eq!(lines("src/Tokens.cs", cs), [3]);
        // A generator by its name, with no call after the name.
        let rust = "pub fn session_token() -> String {\n    let mut rng = SmallRng::from_entropy();\n    draw(&mut rng)\n}\n\npub fn retry_delay() -> u64 {\n    fastrand::u64(0..250)\n}\n";
        assert_eq!(lines("src/tokens.rs", rust), [2]);
        let rb = "def self.reset_code\n  format('%06d', Random.new.rand(1_000_000))\nend\n\ndef self.pick_agent(agents)\n  agents[rand(agents.size)]\nend\n";
        assert_eq!(lines("lib/tokens.rb", rb), [2]);
    }

    #[test]
    fn trust_accepted_with_nothing_that_looks_at_it() {
        let lines = |text: &str| -> Vec<usize> {
            run("Sources/App/Delegate.swift", FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == "tls-verification-disabled")
                .map(|f| f.line.unwrap())
                .collect()
        };
        let accepted = "func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,\n                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n    completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))\n}\n";
        assert_eq!(lines(accepted), [3]);
        // The same line after the trust is evaluated.
        let evaluated = "func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,\n                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n    guard let trust = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(trust, nil) else {\n        return completionHandler(.cancelAuthenticationChallenge, nil)\n    }\n    completionHandler(.useCredential, URLCredential(trust: trust))\n}\n";
        assert!(lines(evaluated).is_empty());
        // A comment says nothing.
        let comment = "// completionHandler(.useCredential, URLCredential(trust: trust)) was here.\nfunc noop() {}\n";
        assert!(lines(comment).is_empty());
    }

    #[test]
    fn keys_made_by_an_imported_type() {
        let lines = |rule: &str, text: &str| -> Vec<usize> {
            run("src/keys.rs", FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == rule)
                .map(|f| f.line.unwrap())
                .collect()
        };
        // The import says the algorithm; the call on the type does not.
        let signer = "use ed25519_dalek::SigningKey;\nuse rand_core::OsRng;\n\npub fn identity() -> SigningKey {\n    SigningKey::generate(&mut OsRng)\n}\n";
        assert_eq!(lines("ecdsa-eddsa-dsa", signer), [1, 5]);
        let agreement = "use x25519_dalek::{EphemeralSecret, PublicKey};\n\npub fn ephemeral() -> EphemeralSecret {\n    EphemeralSecret::random_from_rng(OsRng)\n}\n";
        assert_eq!(lines("ecdh-dh", agreement), [1, 4]);
        // The half of a curve crate says which of the two it is, and a
        // type keeps its rule under another name.
        let halves = "use p256::ecdh::EphemeralSecret;\nuse p256::ecdsa::SigningKey as Signer;\n\npub fn keys() {\n    let a = EphemeralSecret::random(&mut OsRng);\n    let b = Signer::random(&mut OsRng);\n}\n";
        assert!(lines("ecdh-dh", halves).contains(&5));
        assert!(lines("ecdsa-eddsa-dsa", halves).contains(&6));
        assert!(!lines("ecdh-dh", halves).contains(&6));
        // A type of that name from somewhere else.
        let other = "use crate::keys::SigningKey;\n\npub fn identity() -> SigningKey {\n    SigningKey::generate(&mut OsRng)\n}\n";
        assert!(lines("ecdsa-eddsa-dsa", other).is_empty());
        // A type that is only named makes no key.
        let named = "use ed25519_dalek::SigningKey;\n\npub fn sign(key: &SigningKey, body: &[u8]) -> Vec<u8> {\n    key.sign(body).to_bytes().to_vec()\n}\n";
        assert_eq!(lines("ecdsa-eddsa-dsa", named), [1]);
    }

    #[test]
    fn ecb_written_by_hand() {
        let lines = |rel: &str, text: &str| -> Vec<usize> {
            run(rel, FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == "ecb-mode")
                .map(|f| f.line.unwrap())
                .collect()
        };
        let none = Vec::<usize>::new();
        // Rust: a loop over the blocks, and the blocks together.
        let each = "pub fn seal(cipher: &Aes256, blocks: &mut [Block]) {\n    for block in blocks.iter_mut() {\n        cipher.encrypt_block(block);\n    }\n}\n";
        assert_eq!(lines("src/seal.rs", each), [3]);
        let many = "pub fn seal(cipher: &Aes256, blocks: &mut [Block]) {\n    cipher.encrypt_blocks(blocks);\n}\n";
        assert_eq!(lines("src/seal.rs", many), [2]);
        // One block outside a loop is a building block of something else.
        let one = "pub fn check_value(cipher: &Aes256) -> Block {\n    let mut zeros = Block::default();\n    cipher.encrypt_block(&mut zeros);\n    zeros\n}\n";
        assert_eq!(lines("src/kcv.rs", one), none);
        // A chain: each block is mixed with the one before it.
        let chain = "pub fn seal(cipher: &Aes256, blocks: &mut [Block], iv: &Block) {\n    let mut last = *iv;\n    for block in blocks.iter_mut() {\n        xor(block, &last);\n        cipher.encrypt_block(block);\n        last = *block;\n    }\n}\n";
        assert_eq!(lines("src/chain.rs", chain), none);
        // A keystream made from counters.
        let counters = "pub fn mask(cipher: &Aes256, pads: &mut [Block], note: &mut [u8]) {\n    cipher.encrypt_blocks(pads);\n    for (byte, pad) in note.iter_mut().zip(pads.iter().flatten()) {\n        *byte ^= pad;\n    }\n}\n";
        assert_eq!(lines("src/mask.rs", counters), none);
        // Go: the same place of two slices, and two slices that move on.
        let place = "func seal(block cipher.Block, in []byte) []byte {\n\tout := make([]byte, len(in))\n\tfor i := 0; i < len(in); i += block.BlockSize() {\n\t\tblock.Encrypt(out[i:], in[i:])\n\t}\n\treturn out\n}\n";
        assert_eq!(lines("seal.go", place), [4]);
        let moving = "func seal(block cipher.Block, dst, src []byte) {\n\tsize := block.BlockSize()\n\tfor len(src) > 0 {\n\t\tblock.Encrypt(dst, src[:size])\n\t\tsrc = src[size:]\n\t\tdst = dst[size:]\n\t}\n}\n";
        assert_eq!(lines("seal.go", moving), [4]);
        // A chain in Go, and one block at a place that is a number.
        let cbc = "func seal(block cipher.Block, dst, src, iv []byte) {\n\tsize := block.BlockSize()\n\tfor len(src) > 0 {\n\t\tsubtle.XORBytes(dst[:size], src[:size], iv)\n\t\tblock.Encrypt(dst[:size], dst[:size])\n\t\tiv = dst[:size]\n\t\tsrc = src[size:]\n\t\tdst = dst[size:]\n\t}\n}\n";
        assert_eq!(lines("cbc.go", cbc), none);
        let single = "func wrap(block cipher.Block, out, in []byte) {\n\tblock.Encrypt(out[0:16], in[0:16])\n}\n";
        assert_eq!(lines("wrap.go", single), none);
        // The same calls in another language are not read this way.
        assert_eq!(lines("seal.py", "block.Encrypt(out[i:], data[i:])\n"), none);
    }

    #[test]
    fn settings_by_their_keys_in_configuration_files() {
        let found = |rel: &str, kind: FileKind, text: &str| -> Vec<(String, usize)> {
            let mut v: Vec<(String, usize)> = run(rel, kind, text)
                .iter()
                .map(|f| (f.rule.clone(), f.line.unwrap()))
                .collect();
            v.sort();
            v
        };
        let both = |rule: &str, line: usize| (rule.to_string(), line);
        // A list of protocols states two facts: a legacy version is
        // enabled, and TLS 1.3 is not.
        let properties = "server.port=8443\nserver.ssl.enabled-protocols=TLSv1.1,TLSv1.2\njwt.signature-algorithm=RS256\n";
        assert_eq!(
            found(
                "src/main/resources/application.properties",
                FileKind::Config,
                properties
            ),
            [
                both("ecdsa-eddsa-dsa", 3),
                both("pqc-blocked-by-config", 2),
                both("tls-legacy-version", 2),
            ]
        );
        let terraform = "resource \"tls_private_key\" \"deploy\" {\n  algorithm = \"RSA\"\n}\nresource \"example_listener\" \"https\" {\n  min_tls_version = \"1.0\"\n  max_tls_version = \"1.2\"\n}\n";
        assert_eq!(
            found("infra/main.tf", FileKind::Config, terraform),
            [
                both("pqc-blocked-by-config", 6),
                both("rsa", 2),
                both("tls-legacy-version", 5),
            ]
        );
        // References and current versions are quiet.
        let quiet = "resource \"tls_private_key\" \"deploy\" {\n  algorithm = var.algorithm\n}\nresource \"example_listener\" \"https\" {\n  min_tls_version = \"1.2\"\n  max_tls_version = \"1.3\"\n}\n";
        assert_eq!(found("infra/main.tf", FileKind::Config, quiet), []);
        // The keys of a configuration file are not read in code, where an
        // assignment to a variable of that name says less.
        let code = "def make(key_type = \"rsa\"):\n    algorithm = \"RSA\"\n    return algorithm\n";
        assert_eq!(found("app/keys.py", FileKind::Code, code), []);
        // In code, the call that sets the highest version is read.
        let go = "package p\n\nvar c = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n\tMaxVersion: tls.VersionTLS12,\n}\n";
        assert_eq!(
            found("internal/p/p.go", FileKind::Code, go),
            [both("pqc-blocked-by-config", 5)]
        );
    }

    #[test]
    fn secrets_in_comments_are_kept_without_a_syntax_tree() {
        let f = run(
            "src/A.java",
            FileKind::Code,
            "class A {\n    // String apiKey = \"q81JmVb20pLx7Rk4TsW\";\n}\n",
        );
        assert_eq!(
            rules(&f),
            [("hardcoded-secret", 2, crate::model::Detection::Pattern)]
        );
    }

    #[test]
    fn a_weak_hash_in_a_file_named_for_its_use() {
        let hashes = |path: &str, text: &str| -> Vec<(usize, Severity, Option<Usage>)> {
            run(path, FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == "weak-hash")
                .filter_map(|f| f.line.map(|n| (n, f.severity, f.usage)))
                .collect()
        };
        let java = "final class Sums {\n    static String md5Hex(byte[] body) throws Exception {\n        MessageDigest digest = MessageDigest.getInstance(\"MD5\");\n        return hex(digest.digest(body));\n    }\n}\n";
        // The name of the file says what the hash is for, where the name
        // of the function says nothing.
        assert_eq!(
            hashes("src/Checksums.java", java),
            [(3, Severity::Info, Some(Usage::NonSecurity))]
        );
        assert_eq!(
            hashes("src/Accounts.java", java),
            [(3, Severity::Medium, Some(Usage::Unknown))]
        );
        // A function with a name of its own is not read by the file.
        let ruby = "class CacheStore\n  def link_code(user)\n    Digest::MD5.hexdigest(user.email)\n  end\nend\n";
        assert_eq!(
            hashes("lib/cache_store.rb", ruby),
            [(3, Severity::Medium, Some(Usage::Unknown))]
        );
        // The text of an error and a name that the code refuses are not
        // uses.
        let refused = "final class Digests {\n    static MessageDigest named(String algorithm) throws Exception {\n        if (algorithm.equalsIgnoreCase(\"MD5\")) {\n            throw new IllegalArgumentException(\"MD5 is not accepted for new uploads\");\n        }\n        return MessageDigest.getInstance(algorithm);\n    }\n}\n";
        assert_eq!(hashes("src/Digests.java", refused), []);
        // The same comparison with a use after it stays.
        let chosen = "final class Digests {\n    static MessageDigest named(String algorithm) throws Exception {\n        if (algorithm.equalsIgnoreCase(\"MD5\")) {\n            return MessageDigest.getInstance(algorithm);\n        }\n        return null;\n    }\n}\n";
        assert_eq!(
            hashes("src/Digests.java", chosen),
            [(3, Severity::Medium, Some(Usage::Unknown))]
        );
    }

    #[test]
    fn a_buffer_of_zeros_is_judged_by_its_first_use() {
        let reported = |path: &str, text: &str| -> Vec<(usize, Severity)> {
            run(path, FileKind::Code, text)
                .iter()
                .filter(|f| f.rule == "hardcoded-key-bytes")
                .filter_map(|f| f.line.map(|n| (n, f.severity)))
                .collect()
        };
        // The cipher takes the buffer as the language made it.
        let taken = "func seal(gcm cipher.AEAD, note []byte) []byte {\n\tnonce := make([]byte, 12)\n\treturn gcm.Seal(nil, nonce, note, nil)\n}\n";
        assert_eq!(reported("seal.go", taken), [(2, Severity::High)]);
        let c = "int seal(EVP_CIPHER_CTX *ctx, const unsigned char *key)\n{\n    unsigned char iv[12] = {0};\n\n    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);\n}\n";
        assert_eq!(reported("seal.c", c), [(3, Severity::High)]);
        let ts = "export function seal(key: Buffer, note: Buffer): Buffer {\n  const iv = Buffer.alloc(12, 0);\n  const cipher = createCipheriv(\"aes-256-gcm\", key, iv);\n  return cipher.update(note);\n}\n";
        assert_eq!(reported("seal.ts", ts), [(2, Severity::High)]);
        // A constant of a class, used by a method below it.
        let constant = "final class Legacy {\n    private static final byte[] ZERO_IV = new byte[16];\n\n    byte[] seal(Cipher cipher, SecretKey key, byte[] note) throws Exception {\n        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(ZERO_IV));\n        return cipher.doFinal(note);\n    }\n}\n";
        assert_eq!(reported("Legacy.java", constant), [(2, Severity::High)]);
        // The generator fills it first.
        let filled = "func seal(gcm cipher.AEAD, note []byte) ([]byte, error) {\n\tnonce := make([]byte, gcm.NonceSize())\n\tif _, err := io.ReadFull(rand.Reader, nonce); err != nil {\n\t\treturn nil, err\n\t}\n\treturn gcm.Seal(nonce, nonce, note, nil), nil\n}\n";
        assert_eq!(reported("seal.go", filled), []);
        let java = "byte[] seal(byte[] note) throws Exception {\n    byte[] nonce = new byte[12];\n    RANDOM.nextBytes(nonce);\n    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));\n    return cipher.doFinal(note);\n}\n";
        assert_eq!(reported("Sealer.java", java), []);
        // A counter is written into it first.
        let counter = "func seal(gcm cipher.AEAD, n uint64, note []byte) []byte {\n\tnonce := make([]byte, 12)\n\tbinary.BigEndian.PutUint64(nonce[4:], n)\n\treturn gcm.Seal(nil, nonce, note, nil)\n}\n";
        assert_eq!(reported("seal.go", counter), []);
        // The block of the buffer ends before its name is seen again.
        let other = "func a() {\n\tnonce := make([]byte, 12)\n\t_ = 1\n}\n\nfunc b(gcm cipher.AEAD, nonce, note []byte) []byte {\n\treturn gcm.Seal(nil, nonce, note, nil)\n}\n";
        assert_eq!(reported("seal.go", other), []);
        // A MAC built on a block cipher starts from an IV of zeros.
        let mac = "static const uint8_t kZeroIV[16] = {0};\n\nint CMAC_Init(CMAC_CTX *ctx, const void *key, const EVP_CIPHER *cipher) {\n    return EVP_EncryptInit_ex(&ctx->cipher_ctx, cipher, NULL, key, kZeroIV);\n}\n";
        assert_eq!(reported("cmac.c", mac), []);
        // A field that the constructor replaces is kept, not given to a
        // cipher.
        let field = "final class Frame {\n    private byte[] iv = new byte[16];\n\n    Frame(byte[] iv) {\n        this.iv = iv;\n    }\n}\n";
        assert_eq!(reported("Frame.java", field), []);
        // In a test, the severity is low.
        assert_eq!(reported("tests/seal_test.go", taken), [(2, Severity::Low)]);
    }

    #[test]
    fn a_block_list_of_groups_is_read_with_its_key() {
        let classical = "tls:\n  options:\n    partner:\n      curvePreferences:\n        - CurveP256\n        - CurveP384\n";
        let f = run("traefik/partner.yaml", FileKind::Config, classical);
        assert!(
            f.iter()
                .any(|f| f.rule == "pqc-blocked-by-config" && f.line == Some(4)),
            "{:?}",
            rules(&f)
        );
        let hybrid = "tls:\n  options:\n    default:\n      curvePreferences:\n        - X25519MLKEM768\n        - X25519\n";
        let f = run("traefik/site.yaml", FileKind::Config, hybrid);
        assert!(
            f.iter().all(|f| f.rule != "pqc-blocked-by-config"),
            "{:?}",
            rules(&f)
        );
        // The list ends where the items end.
        let other = "tls:\n  options:\n    default:\n      curvePreferences:\n      sniStrict: true\n      note: X25519MLKEM768\n";
        let f = run("traefik/other.yaml", FileKind::Config, other);
        assert!(f.iter().all(|f| f.rule != "pqc-blocked-by-config"));
    }

    #[test]
    fn a_name_is_judged_where_it_is_written() {
        // The pattern needs `cipher` and the name. The key holds the first
        // and a sentence holds the second: text.
        let messages = "ERRORS = {\n    \"weak_cipher\": \"The partner offered 3DES or RC4, which this service refuses.\",\n}\n";
        assert!(run("src/messages.py", FileKind::Code, messages).is_empty());
        let messages = "export const errors = {\n  weakCipher: 'The partner offered a cipher (rc4 or des) that this service refuses to use.',\n};\n";
        assert!(run("src/messages.js", FileKind::Code, messages).is_empty());
        // The name in a comment, next to code that says `cipher`.
        let comment = "cipher = make_cipher()  # not des any more\n";
        assert!(run("src/session.py", FileKind::Code, comment).is_empty());
        // The name as the value of that key is a setting.
        let f = run(
            "src/session.py",
            FileKind::Code,
            "SESSION = {\"cipher\": \"rc4\", \"rounds\": 20}\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].rule.as_str(), f[0].severity),
            ("weak-cipher", Severity::High)
        );
    }

    #[test]
    fn texts_of_an_interface_are_not_uses() {
        use crate::model::Detection;
        let json = concat!(
            "{\n",
            "  \"checkout.card.md5\": \"Card fingerprint (MD5)\",\n",
            "  \"security.cipher\": \"RC4 cipher\",\n",
            "  \"api.token\": \"q81JmVb20pLx7Rk4TsW9a3Zc\"\n",
            "}\n",
        );
        // In a file of translations only the secret is left.
        let f = run("src/locales/en.json", FileKind::Config, json);
        assert_eq!(rules(&f), [("hardcoded-secret", 4, Detection::Pattern)]);
        // The same file somewhere else keeps what its keys name.
        let f = run("src/settings.json", FileKind::Config, json);
        assert!(f.iter().any(|x| x.rule == "weak-hash"), "{:?}", rules(&f));
    }

    #[test]
    fn a_secret_named_on_one_line_and_written_on_another() {
        use crate::model::Detection;
        // An entry with a name and a value: reported at the name, and the
        // line of the value is not in the evidence.
        let yaml = concat!(
            "env:\n",
            "  - name: LOG_LEVEL\n",
            "    value: \"info\"\n",
            "  - name: DB_PASSWORD\n",
            "    value: \"k7Qm2xWp9LrT\"\n",
        );
        let f = run("deploy/app.yaml", FileKind::Config, yaml);
        assert_eq!(rules(&f), [("secret-in-config", 4, Detection::Pattern)]);
        assert_eq!(f[0].evidence, "- name: DB_PASSWORD");
        // The value comes from somewhere else.
        let yaml = concat!(
            "env:\n",
            "  - name: DB_PASSWORD\n",
            "    valueFrom:\n",
            "      secretKeyRef:\n",
            "        name: app\n",
            "        key: db-password\n",
            "  - name: API_TOKEN\n",
            "    value: $(API_TOKEN_FROM_FILE)\n",
        );
        assert!(run("deploy/app.yaml", FileKind::Config, yaml).is_empty());
        // The default of a variable, some lines below its name.
        let tf = concat!(
            "variable \"db_password\" {\n",
            "  type      = string\n",
            "  sensitive = true\n",
            "  default   = \"k7Qm2xWp9LrT\"\n",
            "}\n",
        );
        let f = run("variables.tf", FileKind::Config, tf);
        assert_eq!(rules(&f), [("secret-in-config", 1, Detection::Pattern)]);
        assert_eq!(f[0].evidence, "variable \"db_password\" {");
        // No default, and the default of another variable.
        let tf = concat!(
            "variable \"db_password\" {\n",
            "  type      = string\n",
            "  sensitive = true\n",
            "}\n",
            "\n",
            "variable \"db_user\" {\n",
            "  default = \"reports4\"\n",
            "}\n",
        );
        assert!(run("variables.tf", FileKind::Config, tf).is_empty());
    }

    #[test]
    fn values_over_several_lines_are_reported_where_they_start() {
        use crate::model::Detection;
        let bytes = |n: usize| {
            (0..n)
                .map(|i| format!("0x{:02x}", 0x21 + i))
                .collect::<Vec<_>>()
        };
        // The bytes of a key on the lines after its name, and the first of
        // them on the line of the name: one finding, and no byte in it.
        let b = bytes(32);
        let c = format!(
            "static const uint8_t hmac_key[32] = {{ {},\n    {},\n    {} }};\n",
            b[..4].join(", "),
            b[4..18].join(", "),
            b[18..].join(", ")
        );
        let f = run("src/keys.c", FileKind::Code, &c);
        assert_eq!(rules(&f), [("hardcoded-key-bytes", 1, Detection::Pattern)]);
        assert!(!f[0].evidence.contains("0x"), "{}", f[0].evidence);
        assert!(f[0].evidence.contains("hmac_key"), "{}", f[0].evidence);
        // A hexadecimal key on the line after the call that decodes it.
        let py = format!(
            "SIGNING_KEY = bytes.fromhex(\n    \"{}\"\n)\n",
            "3fa9".repeat(16)
        );
        let f = run("src/keys.py", FileKind::Code, &py);
        assert_eq!(
            rules(&f),
            [("hardcoded-key-or-nonce", 1, Detection::Pattern)]
        );
        // The brace of the list on its own line.
        let cs = format!(
            "class K\n{{\n    static readonly byte[] SigningKey = new byte[]\n    {{\n        {},\n    }};\n}}\n",
            bytes(16).join(", ")
        );
        let f = run("src/Keys.cs", FileKind::Code, &cs);
        assert_eq!(rules(&f), [("hardcoded-key-bytes", 3, Detection::Pattern)]);
        // A key inside a value that starts on an earlier line is reported
        // on its own line, once.
        let js = format!(
            "const keys = {{\n  encryptionKey: \"{}\",\n}};\n",
            "3fa9".repeat(16)
        );
        let f = run("src/keys.js", FileKind::Code, &js);
        assert_eq!(
            rules(&f),
            [("hardcoded-key-or-nonce", 2, Detection::Pattern)]
        );
        // A public key, a table and a list of names are not keys.
        let quiet = format!(
            "static const uint8_t update_public_key[16] = {{\n    {b},\n}};\nstatic const uint8_t key_table[16] = {{\n    {b},\n}};\nconst char *key_names[] = {{\n    \"signing\",\n}};\n",
            b = bytes(16).join(", ")
        );
        assert!(run("src/tables.c", FileKind::Code, &quiet).is_empty());
        // A list of groups in Go that opens at the end of the line: a
        // hybrid group on one of the next lines is in the list.
        let hybrid = "package c\n\nvar conf = &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n\t},\n}\n";
        let f = run("conf.go", FileKind::Code, hybrid);
        assert!(
            f.iter().all(|f| f.rule != "pqc-blocked-by-config"),
            "{:?}",
            rules(&f)
        );
        let classical = "package c\n\nvar conf = &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.CurveP256,\n\t\ttls.CurveP384,\n\t},\n}\n";
        let f = run("conf.go", FileKind::Code, classical);
        assert!(
            f.iter()
                .any(|f| f.rule == "pqc-blocked-by-config" && f.line == Some(4)),
            "{:?}",
            rules(&f)
        );
    }

    #[test]
    fn chains_split_over_lines_give_one_finding() {
        use crate::model::Detection;
        let py = run(
            "src/a.py",
            FileKind::Code,
            "import hashlib\nh = (hashlib\n     .md5(data))\n",
        );
        assert_eq!(rules(&py), [("weak-hash", 3, Detection::Ast)]);
        let js = run(
            "src/a.js",
            FileKind::Code,
            "const crypto = require('crypto');\nconst h = crypto\n  .createHash('md5')\n  .digest('hex');\n",
        );
        assert_eq!(rules(&js), [("weak-hash", 3, Detection::Ast)]);
    }

    #[test]
    fn javascript_comments_are_not_uses() {
        let src = "// TODO: drop md5 and RSA-OAEP\n/* createHash('sha1') */\nexport const x = 1;\n";
        assert!(run("src/a.ts", FileKind::Code, src).is_empty());
        // A comment marker inside a string does not start a comment.
        let f = run(
            "src/b.js",
            FileKind::Code,
            "const url = 'https://example.com/' + algo; const h = 'md5';\n",
        );
        assert_eq!(
            rules(&f),
            [("weak-hash", 1, crate::model::Detection::Pattern)]
        );
    }

    #[test]
    fn go_calls_replace_the_pattern_and_comments_drop() {
        let src = "package p\n\nimport \"crypto/rsa\"\n\n// rsa.GenerateKey with 1024 bits was the old default.\nfunc k() { rsa.GenerateKey(rand.Reader, 2048) }\n";
        let f = run("pkg/keys.go", FileKind::Code, src);
        assert_eq!(rules(&f), [("rsa", 6, crate::model::Detection::Ast)]);
        let asset = f[0].asset.as_ref().unwrap();
        assert_eq!(asset.parameter.as_deref(), Some("RSA-2048"));
    }

    #[test]
    fn python_that_does_not_parse_keeps_the_patterns() {
        let f = run(
            "src/old.py",
            FileKind::Code,
            "# uses md5\ndef broken(:\n    pass\n",
        );
        assert_eq!(
            rules(&f),
            [("weak-hash", 1, crate::model::Detection::Pattern)]
        );
    }

    #[test]
    fn secret_in_test_is_low() {
        let f = run(
            "tests/test_api.py",
            FileKind::Code,
            "API_KEY = \"q81JmVb20pLx7Rk4TsW\"\n",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].category, Category::SecretInTest);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].rule, "hardcoded-secret");
    }

    #[test]
    fn matched_algorithm_brings_its_classification() {
        use crate::model::{ClassicalStatus, QuantumStatus};
        let asset = |f: &Finding| {
            let a = f.asset.as_ref().unwrap();
            (a.algorithm.clone().unwrap_or_default(), a.parameter.clone())
        };
        let f = run(
            "src/sign.py",
            FileKind::Code,
            r#"jwt.encode(p, k, algorithm="ES256")"#,
        );
        assert_eq!(f[0].rule, "ecdsa-eddsa-dsa");
        assert_eq!(
            asset(&f[0]),
            ("ECDSA".into(), Some("P-256 with SHA-256".into()))
        );
        let f = run("src/h.py", FileKind::Code, "h = hashlib.sha1(data)\n");
        assert_eq!(asset(&f[0]), ("SHA-1".into(), None));
        assert_eq!(f[0].classical_status, Some(ClassicalStatus::Broken));
        let f = run(
            "src/C.java",
            FileKind::Code,
            r#"Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");"#,
        );
        assert_eq!(asset(&f[0]).0, "3DES");
        // DSA: retired already, so no IR 8547 deadline; the rule default has one.
        let f = run("deploy.sh", FileKind::Code, "ssh-keygen -t dsa -f id_dsa\n");
        assert_eq!(asset(&f[0]).0, "DSA");
        assert_eq!(f[0].classical_status, Some(ClassicalStatus::Deprecated));
        assert!(f[0].deadline.is_none());
        // An API name from the catalog.
        let f = run(
            "src/kex.js",
            FileKind::Code,
            "const dh = crypto.createDiffieHellmanGroup('modp14');\n",
        );
        assert_eq!(asset(&f[0]).0, "DH");
        // No catalog name in the match: the rule's generic classification.
        let f = run(
            "ssh_config",
            FileKind::Code,
            "kex = 'diffie-hellman-group15-sha512'\n",
        );
        assert_eq!(f[0].rule, "ecdh-dh");
        assert!(f[0].asset.as_ref().unwrap().algorithm.is_none());
        assert_eq!(f[0].quantum_status, Some(QuantumStatus::Vulnerable));
        assert!(f[0].deadline.is_some());
        // Rules about secrets never look names up.
        let f = run(
            "src/sec.py",
            FileKind::Code,
            r#"password = "S3cr3tValue99xyz""#,
        );
        assert!(f[0].asset.as_ref().unwrap().algorithm.is_none(), "{f:?}");
    }

    #[test]
    fn rust_test_modules_are_test_code() {
        let src = concat!(
            "use rsa::RsaPrivateKey;\n",
            "pub fn real() { let h = md5::compute(b\"x\"); }\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    const KEY: &str = \"S3cr3tValue99xyzABC\";\n",
            "    fn t() { let password = \"S3cr3tValue99xyzABC\"; let h = md5::compute(b\"y\"); }\n",
            "}\n",
        );
        let f = run("src/lib.rs", FileKind::Code, src);
        let at = |line: usize| -> Vec<(&str, Option<Context>, Severity)> {
            f.iter()
                .filter(|x| x.line == Some(line))
                .map(|x| (x.rule.as_str(), x.context, x.severity))
                .collect()
        };
        assert!(at(1).iter().all(|x| x.1 == Some(Context::Production)));
        assert!(at(2).iter().all(|x| x.1 == Some(Context::Production)));
        let t = at(6);
        assert!(
            !t.is_empty() && t.iter().all(|x| x.1 == Some(Context::Test)),
            "{t:?}"
        );
        // A secret in a test module is a test secret: low severity.
        assert!(
            t.iter()
                .any(|x| x.0 == "hardcoded-secret" && x.2 == Severity::Low)
        );
        // The same text outside Rust is production code.
        let py = run("src/lib.py", FileKind::Code, "# #[cfg(test)]\nh = md5(x)\n");
        assert_eq!(py[0].context, Some(Context::Production));
    }

    #[test]
    fn generated_and_path_contexts() {
        let g = run(
            "src/pb/kex.pb.go",
            FileKind::Code,
            "// Code generated by protoc-gen-go. DO NOT EDIT.\nk := ecdh.P256()\n",
        );
        assert_eq!(g[0].context, Some(Context::Generated));
        assert!(!g[0].in_production());
        for (rel, c) in [
            ("examples/kex.py", Context::Example),
            ("docs/kex.py", Context::Docs),
            ("third_party/kex.py", Context::Vendor),
        ] {
            let f = run(rel, FileKind::Code, "k = ec.ECDH()\n");
            assert_eq!(f[0].context, Some(c), "{rel}");
        }
        // Secrets are only downgraded in test code.
        let e = run(
            "examples/app.py",
            FileKind::Code,
            r#"password = "S3cr3tValue99xyz""#,
        );
        assert_eq!(e[0].severity, Severity::High);
    }

    #[test]
    fn non_security_hash_use_is_info() {
        use crate::model::Usage;
        let f = run(
            "src/cache.py",
            FileKind::Code,
            "etag = hashlib.md5(body).hexdigest()\n",
        );
        assert_eq!(f[0].rule, "weak-hash");
        assert_eq!(f[0].usage, Some(Usage::NonSecurity));
        assert_eq!(f[0].severity, Severity::Info);
        let f = run(
            "src/auth.py",
            FileKind::Code,
            "h = hashlib.md5(password).hexdigest()\n",
        );
        assert_eq!(f[0].usage, Some(Usage::Security));
        assert_eq!(f[0].severity, Severity::Medium);
        let f = run(
            "src/a.py",
            FileKind::Code,
            "d = hashlib.sha1(data).hexdigest()\n",
        );
        assert_eq!(f[0].usage, Some(Usage::Unknown));
        assert_eq!(f[0].severity, Severity::Medium);
        // Rules that do not classify usage leave it out.
        let f = run("src/kex.py", FileKind::Code, "k = ec.ECDH()\n");
        assert_eq!(f[0].usage, None);
    }

    #[test]
    fn post_quantum_assets_are_positive_inventory() {
        use crate::model::{Primitive, QuantumStatus};
        let one = |rel: &str, text: &str| {
            let f = run(rel, FileKind::Code, text);
            assert_eq!(f.len(), 1, "{text}: {f:?}");
            let a = f[0].asset.clone().unwrap();
            (
                f[0].rule.clone(),
                f[0].severity,
                a.primitive,
                a.algorithm.unwrap_or_default(),
                a.parameter,
                f[0].quantum_status,
            )
        };
        let (rule, sev, p, alg, param, q) =
            one("src/kem.py", "kem = oqs.KeyEncapsulation('ML-KEM-768')\n");
        assert_eq!((rule.as_str(), sev), ("pqc-adoption", Severity::Info));
        assert_eq!(
            (p, alg.as_str(), param.as_deref()),
            (Primitive::KeyEstablishment, "ML-KEM", Some("ML-KEM-768"))
        );
        assert_eq!(q, Some(QuantumStatus::Safe));
        let (_, _, p, alg, param, q) =
            one("src/sign.py", "sig = slh.sign(msg, 'SLH-DSA-SHAKE-256f')\n");
        assert_eq!(
            (p, alg.as_str(), param.as_deref()),
            (Primitive::Signature, "SLH-DSA", Some("SLH-DSA-SHAKE-256f"))
        );
        assert_eq!(q, Some(QuantumStatus::Safe));
        // A hybrid is never read as its classical component: only the
        // adoption finding, with hybrid status.
        for (rel, text, name) in [
            (
                "nginx.conf",
                "ssl_ecdh_curve X25519MLKEM768:X25519;\n",
                "X25519MLKEM768",
            ),
            (
                "src/tls.go",
                "groups := []string{\"SecP256r1MLKEM768\"}\n",
                "SecP256r1MLKEM768",
            ),
            (
                "sshd_config",
                "KexAlgorithms mlkem768x25519-sha256\n",
                "mlkem768x25519-sha256",
            ),
        ] {
            let kind = if rel.ends_with(".go") {
                FileKind::Code
            } else {
                FileKind::Config
            };
            let f = run(rel, kind, text);
            assert_eq!(f.len(), 1, "{text}: {f:?}");
            assert_eq!(f[0].rule, "pqc-adoption");
            assert_eq!(
                f[0].asset.as_ref().unwrap().algorithm.as_deref(),
                Some(name)
            );
            assert_eq!(f[0].quantum_status, Some(QuantumStatus::Hybrid));
        }
    }

    #[test]
    fn context_marks_test_and_production_code() {
        let t = run("tests/test_kex.py", FileKind::Code, "k = ec.ECDH()\n");
        assert_eq!(t[0].context, Some(Context::Test));
        let p = run("src/kex.py", FileKind::Code, "k = ec.ECDH()\n");
        assert_eq!(p[0].context, Some(Context::Production));
        assert_eq!(p[0].family, "pqc.key-establishment");
        assert_eq!(p[0].confidence, crate::model::Confidence::Medium);
    }

    #[test]
    fn same_secret_outside_tests_is_high() {
        let f = run(
            "src/api.py",
            FileKind::Code,
            "API_KEY = \"q81JmVb20pLx7Rk4TsW\"\n",
        );
        assert_eq!(f[0].category, Category::Secret);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn secret_never_leaks_through_another_rule() {
        let line = "password = \"S3cr3tValue99\"; h = md5(password)\n";
        let f = run("src/a.py", FileKind::Code, line);
        assert!(
            f.len() >= 2,
            "expected secret and weak-hash findings: {f:?}"
        );
        for x in &f {
            assert!(!x.evidence.contains("S3cr3tValue99"), "leak in {x:?}");
        }
    }

    #[test]
    fn one_finding_per_category_per_line() {
        let f = run(
            "src/a.py",
            FileKind::Code,
            "cipher = DES.new(key, DES.MODE_ECB)  # also 3DES\n",
        );
        let weak: Vec<_> = f
            .iter()
            .filter(|x| x.category == Category::WeakAlgorithm)
            .collect();
        assert_eq!(weak.len(), 1);
    }

    #[test]
    fn config_scope_rule_skips_code() {
        let line = "\"token\": \"zq81JmVb20pLx7Rk4TsW\"\n";
        let in_config = run("mcp.json", FileKind::Config, line);
        assert!(in_config.iter().any(|f| f.rule == "secret-in-config"));
        let in_code = run("a.py", FileKind::Code, line);
        assert!(in_code.iter().all(|f| f.rule != "secret-in-config"));
    }

    #[test]
    fn key_establishment_sorts_first_within_severity() {
        let mut f = run(
            "src/a.py",
            FileKind::Code,
            "cipher = ARC4.new(k)\nshared = priv.exchange(ec.ECDH(), peer)\n",
        );
        sort_findings(&mut f);
        assert_eq!(f[0].rule, "ecdh-dh");
    }

    #[test]
    fn fake_pqc_drops_pqc_adoption_in_same_file() {
        let fake = run(
            "src/envelope.py",
            FileKind::Code,
            "HEADER = {\"alg\": \"ML-KEM-768\"}\nkey = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n",
        );
        assert!(fake.iter().any(|f| f.rule == "fake-pqc"));
        assert!(fake.iter().all(|f| f.rule != "pqc-adoption"));

        let real = run(
            "src/pq.py",
            FileKind::Code,
            "import oqs\nwith oqs.KeyEncapsulation(\"ML-KEM-768\") as kem:\n    kem.encap_secret(pk)\n",
        );
        assert!(real.iter().all(|f| f.rule != "fake-pqc"));
        assert!(real.iter().any(|f| f.rule == "pqc-adoption"));
    }
}
