// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Static inventory engine behind `scoras-pqc scan`: rule catalog, tree walk,
//! whole-file rules and secret redaction. Read-only and offline: it never
//! modifies the target and never opens a network connection.

pub mod file_rules;
pub mod redact;
pub mod rules;
pub mod walk;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::model::{Category, Context, Finding, Severity};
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
}

impl Default for ScanOptions<'_> {
    fn default() -> Self {
        Self {
            skip_rel: Vec::new(),
            keep_path: &|_| true,
            threads: 0,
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
    /// Files excluded by `keep_path` (`.pqcignore` globs); never read.
    pub files_ignored: usize,
    pub findings: Vec<Finding>,
    pub duration: Duration,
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
    let (candidates, walk_skipped) = walk::collect(root, &opts.skip_rel, &keep);

    let threads = match opts.threads {
        0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
        n => n,
    }
    .min(candidates.len().max(1));

    let next = AtomicUsize::new(0);
    let skipped = AtomicUsize::new(walk_skipped);
    let scanned = AtomicUsize::new(0);
    let collected: Mutex<Vec<Finding>> = Mutex::new(Vec::new());

    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(c) = candidates.get(i) else { break };
                    match std::fs::read(&c.path) {
                        Ok(bytes) if !is_binary(&bytes) => {
                            scanned.fetch_add(1, Ordering::Relaxed);
                            let text = String::from_utf8_lossy(&bytes);
                            scan_text(c, &text, &mut local);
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
            });
        }
    });

    let mut findings = collected.into_inner().expect("findings lock poisoned");
    crate::fingerprint::assign(&mut findings);
    sort_findings(&mut findings);
    Ok(ScanResult {
        root: root.to_path_buf(),
        files_scanned: scanned.into_inner(),
        files_skipped: skipped.into_inner(),
        files_ignored: ignored.into_inner(),
        findings,
        duration: started.elapsed(),
    })
}

/// A NUL byte in the first 8 KiB marks a binary file.
fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|&b| b == 0)
}

/// Apply every rule to one file's text.
pub fn scan_text(c: &Candidate, text: &str, out: &mut Vec<Finding>) {
    for (n, line) in text.lines().enumerate() {
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        scan_line(c, n + 1, line, out);
    }
    // Whole-file heuristics are about claims in application code; test files
    // routinely name algorithms without calling them, so they are skipped.
    if c.kind == FileKind::Code && !c.is_test {
        for (id, description) in file_rules::evaluate(text) {
            let mut f = catalog::expect(id).finding(description.to_string());
            f.file = Some(c.rel.clone());
            f.context = Some(Context::Production);
            out.push(f);
        }
    }
}

fn scan_line(c: &Candidate, line_no: usize, line: &str, out: &mut Vec<Finding>) {
    // Any secret on the line forces redacted evidence for every finding on it,
    // so a non-secret rule can never echo a secret that shares its line.
    let secret_span = LINE_RULES
        .iter()
        .filter(|r| r.redact && r.scope.applies(c.kind))
        .filter_map(|r| r.re.find(line))
        .map(|m| (m.start(), m.end()))
        .min();

    let mut seen: Vec<Category> = Vec::new();
    for rule in LINE_RULES.iter() {
        if !rule.scope.applies(c.kind) {
            continue;
        }
        if !rule.re.is_match(line) {
            continue;
        }
        if rule.unless.as_ref().is_some_and(|u| u.is_match(line)) {
            continue;
        }
        let meta = catalog::expect(rule.id);
        let (mut category, mut severity) = (meta.category, meta.severity);
        if c.is_test && matches!(category, Category::Secret | Category::HardcodedKey) {
            category = Category::SecretInTest;
            severity = Severity::Low;
        }
        if seen.contains(&category) {
            continue;
        }
        seen.push(category);
        let evidence = match secret_span {
            Some((s, e)) => redact::redact(line, s, e),
            None => redact::snippet(line),
        };
        let mut f = meta.finding(evidence);
        if rule.names_algorithm
            && let Some(p) = meta.primitive
            && let Some(m) = rule.re.find(line)
            && let Some(a) = algorithms::resolve_match(line, m.start(), m.end(), p)
        {
            a.apply(&mut f);
        }
        f.category = category;
        f.severity = severity;
        f.file = Some(c.rel.clone());
        f.line = Some(line_no);
        f.context = Some(if c.is_test {
            Context::Test
        } else {
            Context::Production
        });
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
            is_test: walk::is_test_path(rel),
        }
    }

    fn run(rel: &str, kind: FileKind, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        scan_text(&cand(rel, kind), text, &mut out);
        out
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
}
