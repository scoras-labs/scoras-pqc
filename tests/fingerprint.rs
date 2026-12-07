// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Fingerprints through the real scanner: independent of thread scheduling,
//! unique per finding, and unchanged when code moves within a file.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use scoras_pqc::scan::{self, ScanOptions};

fn scan_with(root: &Path, threads: usize) -> Vec<(String, usize, String, String)> {
    let opts = ScanOptions {
        threads,
        ..ScanOptions::default()
    };
    let mut v: Vec<_> = scan::scan(root, &opts)
        .unwrap()
        .findings
        .into_iter()
        .map(|f| {
            (
                f.file.unwrap_or_default(),
                f.line.unwrap_or(0),
                f.rule,
                f.fingerprint,
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn independent_of_threads_and_unique() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let one = scan_with(&root, 1);
    let many = scan_with(&root, 8);
    assert!(one.len() > 50, "fixtures should yield many findings");
    assert_eq!(one, many);
    let unique: HashSet<&str> = one.iter().map(|x| x.3.as_str()).collect();
    assert_eq!(unique.len(), one.len(), "fingerprints must be unique");
    assert!(one.iter().all(|x| x.3.len() == 32));
}

struct TempTree(PathBuf);

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn moving_code_keeps_the_fingerprint() {
    let dir = std::env::temp_dir().join(format!("scoras-pqc-fp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let _guard = TempTree(dir.clone());
    let file = dir.join("src/kex.py");
    let body = "shared = key.exchange(ec.ECDH(), peer)\nh = hashlib.md5(data)\n";
    std::fs::write(&file, body).unwrap();
    let before = scan_with(&dir, 1);
    // Insert lines above and re-indent: lines change, fingerprints do not.
    let moved = format!(
        "import os\n\n\ndef f():\n    pass\n\n{}",
        body.replace('\n', "\n  ")
    );
    std::fs::write(&file, moved).unwrap();
    let after = scan_with(&dir, 1);
    let fp = |v: &[(String, usize, String, String)]| -> Vec<(String, String)> {
        let mut x: Vec<_> = v.iter().map(|t| (t.2.clone(), t.3.clone())).collect();
        x.sort();
        x
    };
    assert_ne!(before[0].1, after[0].1, "lines moved");
    assert_eq!(fp(&before), fp(&after));
    // Editing the flagged text changes it.
    std::fs::write(&file, body.replace("md5(data)", "md5(other)")).unwrap();
    assert_ne!(fp(&before), fp(&scan_with(&dir, 1)));
}
