// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Tree walk: which files are read, how they are classified, and which
//! directories are skipped. Symbolic links are never followed, so a scan
//! cannot escape its root.

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

/// Directories never descended into (dependencies, build output, caches, VCS).
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "target",
    "venv",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".cargo",
    ".gradle",
    ".terraform",
    "vendor",
    "site-packages",
    "Pods",
    "coverage",
    ".idea",
    ".vscode",
];

/// Files larger than this are skipped (minified bundles, data dumps).
pub const MAX_FILE_BYTES: u64 = 2_000_000;

/// Source code extensions.
const CODE_EXTS: &[&str] = &[
    "py",
    "pyi",
    "js",
    "mjs",
    "cjs",
    "ts",
    "mts",
    "cts",
    "tsx",
    "jsx",
    "vue",
    "svelte",
    "rs",
    "go",
    "java",
    "kt",
    "kts",
    "scala",
    "groovy",
    "gradle",
    "rb",
    "php",
    "c",
    "h",
    "cc",
    "cpp",
    "cxx",
    "hpp",
    "hh",
    "cs",
    "vb",
    "fs",
    "swift",
    "m",
    "mm",
    "dart",
    "lua",
    "pl",
    "pm",
    "r",
    "jl",
    "ex",
    "exs",
    "erl",
    "hs",
    "clj",
    "zig",
    "nim",
    "sol",
    "sh",
    "bash",
    "zsh",
    "ksh",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "sql",
    "dockerfile",
];

/// Configuration extensions.
const CONFIG_EXTS: &[&str] = &[
    "json",
    "jsonc",
    "yaml",
    "yml",
    "toml",
    "env",
    "ini",
    "cfg",
    "conf",
    "cnf",
    "properties",
    "xml",
    "plist",
    "tf",
    "tfvars",
    "hcl",
];

/// Extension-less code files recognized by name (compared lowercase).
const CODE_NAMES: &[&str] = &[
    "dockerfile",
    "containerfile",
    "jenkinsfile",
    "makefile",
    "vagrantfile",
];

/// Configuration files recognized by name (compared lowercase).
const CONFIG_NAMES: &[&str] = &[
    ".env",
    ".npmrc",
    ".yarnrc",
    ".pypirc",
    ".netrc",
    ".gitconfig",
    ".curlrc",
    ".wgetrc",
    "sshd_config",
    "ssh_config",
];

/// Directory names that mark a test path.
const TEST_DIRS: &[&str] = &["test", "tests", "spec", "specs", "__tests__", "testdata"];

/// How a file is treated by the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Code,
    Config,
}

/// A file selected for scanning.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub path: PathBuf,
    /// Path relative to the root, `/`-separated.
    pub rel: String,
    pub kind: FileKind,
    pub is_test: bool,
}

/// Classify a file by name and extension. `None` means "not scanned".
pub fn classify(path: &Path) -> Option<FileKind> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if CODE_NAMES.contains(&name.as_str()) {
        return Some(FileKind::Code);
    }
    if CONFIG_NAMES.contains(&name.as_str()) || name.starts_with(".env.") {
        return Some(FileKind::Config);
    }
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    if CODE_EXTS.contains(&ext.as_str()) {
        Some(FileKind::Code)
    } else if CONFIG_EXTS.contains(&ext.as_str()) {
        Some(FileKind::Config)
    } else {
        None
    }
}

/// True for test paths: a directory named like `tests/`, or a file named
/// `test_*`, `*_test.*`, `*.test.*`, `*.spec.*`, `*_spec.*`, `*Test.*`.
pub fn is_test_path(rel: &str) -> bool {
    let mut parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
    let Some(file) = parts.pop() else {
        return false;
    };
    if parts
        .iter()
        .any(|d| TEST_DIRS.contains(&d.to_ascii_lowercase().as_str()))
    {
        return true;
    }
    let lower = file.to_ascii_lowercase();
    let stem = file.split('.').next().unwrap_or(file);
    lower.starts_with("test_")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || stem.to_ascii_lowercase().ends_with("_test")
        || stem.to_ascii_lowercase().ends_with("_spec")
        || stem.ends_with("Test")
        || stem.ends_with("Tests")
}

/// `/`-separated path of `path` relative to `root`.
pub fn relative(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

/// Walk `root` and return the files to scan, sorted by relative path.
///
/// `skip_rel` lists `/`-separated paths (relative to the root) that are
/// pruned, such as the report output directory. `keep` decides, from the
/// relative path, whether a file is scanned at all (`.pqcignore` globs).
pub fn collect(
    root: &Path,
    skip_rel: &[String],
    keep: &dyn Fn(&str) -> bool,
) -> (Vec<Candidate>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if SKIP_DIRS.contains(&name.as_ref()) {
                    return false;
                }
                let rel = relative(root, e.path());
                if skip_rel.contains(&rel) {
                    return false;
                }
            }
            true
        });
    for entry in walker {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(kind) = classify(path) else {
            continue;
        };
        let rel = relative(root, path);
        if !keep(&rel) {
            continue;
        }
        match entry.metadata() {
            Ok(m) if m.len() <= MAX_FILE_BYTES => {}
            _ => {
                skipped += 1;
                continue;
            }
        }
        out.push(Candidate {
            path: path.to_path_buf(),
            is_test: is_test_path(&rel),
            rel,
            kind,
        });
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    (out, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_extension_and_name() {
        assert_eq!(classify(Path::new("a/b.py")), Some(FileKind::Code));
        assert_eq!(classify(Path::new("a/Dockerfile")), Some(FileKind::Code));
        assert_eq!(classify(Path::new("nginx.conf")), Some(FileKind::Config));
        assert_eq!(classify(Path::new(".env")), Some(FileKind::Config));
        assert_eq!(
            classify(Path::new(".env.production")),
            Some(FileKind::Config)
        );
        assert_eq!(
            classify(Path::new("etc/ssh/sshd_config")),
            Some(FileKind::Config)
        );
        assert_eq!(classify(Path::new("README.md")), None);
        assert_eq!(classify(Path::new("image.png")), None);
        assert_eq!(classify(Path::new("Cargo.lock")), None);
    }

    #[test]
    fn test_paths() {
        for p in [
            "tests/a.py",
            "src/test/java/A.java",
            "spec/models/user_spec.rb",
            "app/__tests__/x.js",
            "pkg/testdata/k.json",
            "test_crypto.py",
            "crypto_test.go",
            "button.test.tsx",
            "api.spec.ts",
            "src/CryptoTest.java",
            "src/CryptoTests.cs",
        ] {
            assert!(is_test_path(p), "{p} should be a test path");
        }
        for p in [
            "src/crypto.py",
            "latest.py",
            "contest/main.go",
            "src/attestation.rs",
            "docs/testing.md",
        ] {
            assert!(!is_test_path(p), "{p} should not be a test path");
        }
    }

    #[test]
    fn relative_uses_forward_slashes() {
        let root = Path::new("/r");
        assert_eq!(relative(root, Path::new("/r/a/b.rs")), "a/b.rs");
    }
}
