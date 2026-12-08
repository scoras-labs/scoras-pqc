// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Tree walk: which files are read, how they are classified, and which
//! directories are skipped. Symbolic links are never followed, so a scan
//! cannot escape its root.
//!
//! Inside a Git repository, `.gitignore` files are applied at every level,
//! as Git does (including those in parent directories up to the repository
//! root). Global and per-clone excludes (`core.excludesFile`,
//! `.git/info/exclude`) are not, so the result does not depend on the
//! machine. Unlike Git, a file that matches is skipped even when it is
//! tracked. Hidden files are scanned.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ::ignore::WalkBuilder;
use regex::Regex;

use crate::model::Context;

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

/// Lockfiles that have the extension of a configuration file. A lockfile
/// lists dependencies by name, version and digest: a package named after an
/// algorithm is not a use of it, and nothing in the file is a setting. The
/// other lockfiles (`Cargo.lock`, `yarn.lock`, `go.sum`) have extensions that
/// are not read.
const LOCK_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "packages.lock.json",
    "conda-lock.yml",
    "conda-lock.yaml",
];

/// Template extensions: `nginx.conf.j2` is read as the configuration file it
/// renders, when the name without the extension is one.
const TEMPLATE_EXTS: &[&str] = &["j2", "jinja", "jinja2", "tmpl", "tpl", "template", "erb"];

/// Directories of web server site configurations, whose files often have no
/// extension (`sites-available/default`).
const SITE_DIRS: &[&str] = &["sites-available", "sites-enabled"];

/// Key and certificate extensions, read by the key parsers (see
/// [`crate::keys`]) instead of the line rules.
const KEY_EXTS: &[&str] = &[
    "pem", "crt", "cer", "der", "key", "pub", "csr", "p8", "jwk", "jwks",
];

/// Key files recognized by name (compared lowercase): OpenSSH defaults.
const KEY_NAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "authorized_keys",
    "authorized_keys2",
];

/// Directory names that mark a test path.
const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "spec",
    "specs",
    "__tests__",
    "testdata",
    "fixtures",
    "__fixtures__",
];

/// Directories of third-party code kept in the tree. (`vendor/` and
/// `node_modules/` are not scanned at all; see [`SKIP_DIRS`].)
const VENDOR_DIRS: &[&str] = &["third_party", "third-party", "thirdparty", "3rdparty"];

/// Directories of examples and samples.
const EXAMPLE_DIRS: &[&str] = &["examples", "example", "samples", "sample"];

/// Directories of documentation.
const DOCS_DIRS: &[&str] = &["docs", "doc", "documentation"];

/// Directories that hold the texts of an interface, one file or one
/// directory for each language. `lang/` is left out: it also holds what a
/// project keeps for each programming language.
const TRANSLATION_DIRS: &[&str] = &[
    "locales",
    "locale",
    "_locales",
    "i18n",
    "l10n",
    "translations",
];

/// True for a file under a directory of translations (`locales/en.json`,
/// `i18n/pt-BR/checkout.yml`). What such a data file holds is text for
/// people.
pub fn is_translation_path(rel: &str) -> bool {
    let mut parts = rel.split('/').filter(|p| !p.is_empty()).rev();
    parts.next();
    parts.any(|d| TRANSLATION_DIRS.contains(&d.to_ascii_lowercase().as_str()))
}

/// How a file is treated by the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Code,
    Config,
    /// Keys and certificates (PEM, DER, JSON Web Keys, OpenSSH).
    Keys,
}

/// A file selected for scanning.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub path: PathBuf,
    /// Path relative to the root, `/`-separated.
    pub rel: String,
    pub kind: FileKind,
    /// Context from the path alone (see [`path_context`]); the scanner may
    /// refine it from the content (generated headers, `#[cfg(test)]`).
    pub context: Context,
    /// The context was set by the user (configuration file): the content
    /// does not refine it.
    pub context_fixed: bool,
}

/// Classify a file by name and extension. `None` means "not scanned".
pub fn classify(path: &Path) -> Option<FileKind> {
    by_name(path).or_else(|| {
        // Any other file of a site directory (`default`, `example.org`).
        let parent = path.parent()?.file_name()?.to_str()?.to_ascii_lowercase();
        SITE_DIRS
            .contains(&parent.as_str())
            .then_some(FileKind::Config)
    })
}

fn by_name(path: &Path) -> Option<FileKind> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if LOCK_NAMES.contains(&name.as_str()) {
        return None;
    }
    if CODE_NAMES.contains(&name.as_str()) {
        return Some(FileKind::Code);
    }
    if CONFIG_NAMES.contains(&name.as_str()) || name.starts_with(".env.") {
        return Some(FileKind::Config);
    }
    if KEY_NAMES.contains(&name.as_str()) {
        return Some(FileKind::Keys);
    }
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    if TEMPLATE_EXTS.contains(&ext.as_str()) {
        return by_name(&path.with_extension("")).filter(|k| *k == FileKind::Config);
    }
    if CODE_EXTS.contains(&ext.as_str()) {
        Some(FileKind::Code)
    } else if CONFIG_EXTS.contains(&ext.as_str()) {
        Some(FileKind::Config)
    } else if KEY_EXTS.contains(&ext.as_str()) {
        Some(FileKind::Keys)
    } else {
        None
    }
}

/// True for test paths: a directory named like `tests/`, or a file named
/// `test_*`, `*_test.*`, `*_tests.*`, `*.test.*`, `*.spec.*`, `*_spec.*`,
/// `*Test.*`.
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
        || stem.to_ascii_lowercase().ends_with("_tests")
        || stem.to_ascii_lowercase().ends_with("_spec")
        || stem.ends_with("Test")
        || stem.ends_with("Tests")
}

/// Context of a file from its path, first match wins: vendored
/// (`third_party/`), test ([`is_test_path`]), example (`examples/`,
/// `samples/`), documentation (`docs/`, `doc/`), else production.
pub fn path_context(rel: &str) -> Context {
    let dirs: Vec<String> = rel
        .split('/')
        .filter(|p| !p.is_empty())
        .rev()
        .skip(1)
        .map(str::to_ascii_lowercase)
        .collect();
    let under = |set: &[&str]| dirs.iter().any(|d| set.contains(&d.as_str()));
    if under(VENDOR_DIRS) {
        Context::Vendor
    } else if is_test_path(rel) {
        Context::Test
    } else if under(EXAMPLE_DIRS) {
        Context::Example
    } else if under(DOCS_DIRS) {
        Context::Docs
    } else {
        Context::Production
    }
}

/// True when one of the first lines is a comment saying the file is
/// generated (`Code generated ... DO NOT EDIT.`, `@generated`,
/// `auto-generated`, `automatically generated`, `generated by`).
pub fn has_generated_header(text: &str) -> bool {
    static MARK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)^\s*(?://+|#+|/\*+|\*|--|;+|<!--|\{-)\s*",
            r".*(?:@generated\b|\bcode generated\b|\bauto-?generated\b",
            r"|\bautomatically generated\b|\bgenerated by\b|\bdo not edit\b.*\bgenerated\b)",
        ))
        .expect("valid pattern")
    });
    text.lines()
        .take(GENERATED_HEADER_LINES)
        .any(|l| MARK.is_match(l))
}

/// How many leading lines [`has_generated_header`] reads.
const GENERATED_HEADER_LINES: usize = 10;

/// `/`-separated path of `path` relative to `root`.
pub fn relative(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

/// True when `root` or one of its parents holds `.git` (a directory, or a
/// file in a linked worktree or submodule): the same test the walk uses to
/// decide whether `.gitignore` applies.
pub fn in_git_repository(root: &Path) -> bool {
    git_root(root).is_some()
}

/// The nearest directory at or above `root` that holds `.git`.
pub fn git_root(root: &Path) -> Option<PathBuf> {
    let abs = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    abs.ancestors()
        .find(|d| d.join(".git").exists())
        .map(Path::to_path_buf)
}

/// `root` relative to its repository root, with `/` separators: empty at
/// the repository root or outside a repository.
pub fn path_in_repository(root: &Path) -> String {
    let Some(top) = git_root(root) else {
        return String::new();
    };
    let abs = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    abs.strip_prefix(&top)
        .map(|rel| {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

/// Walk `root` and return the files to scan, sorted by relative path.
///
/// `skip_rel` lists `/`-separated paths (relative to the root) that are
/// pruned, such as the report output directory. `keep` decides, from the
/// relative path, whether a file is scanned at all (ignore-file globs).
/// `context_for` can set a file's context from its relative path, in place
/// of [`path_context`]. `gitignore` applies `.gitignore` files inside a Git
/// repository.
pub fn collect(
    root: &Path,
    skip_rel: &[String],
    keep: &dyn Fn(&str) -> bool,
    context_for: &dyn Fn(&str) -> Option<Context>,
    gitignore: bool,
) -> (Vec<Candidate>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let root_buf = root.to_path_buf();
    let skip: Vec<String> = skip_rel.to_vec();
    let walker = WalkBuilder::new(root)
        .standard_filters(false)
        .git_ignore(gitignore)
        .parents(gitignore)
        .require_git(true)
        .follow_links(false)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_some_and(|t| t.is_dir()) {
                let name = e.file_name().to_string_lossy();
                if SKIP_DIRS.contains(&name.as_ref()) {
                    return false;
                }
                let rel = relative(&root_buf, e.path());
                if skip.contains(&rel) {
                    return false;
                }
            }
            true
        })
        .build();
    for entry in walker {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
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
        let fixed = context_for(&rel);
        out.push(Candidate {
            path: path.to_path_buf(),
            context: fixed.unwrap_or_else(|| path_context(&rel)),
            context_fixed: fixed.is_some(),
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

    /// A tree with nested `.gitignore` files; `git` adds a `.git` marker.
    fn tree(name: &str, git: bool) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("scoras-pqc-walk-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files = [
            (".gitignore", "ignored.py\n*.gen.py\n!keep.gen.py\n/out/\n"),
            ("kept.py", ""),
            ("ignored.py", ""),
            ("a.gen.py", ""),
            ("keep.gen.py", ""),
            ("out/report.py", ""),
            (".hidden/x.py", ""),
            ("sub/.gitignore", "local.py\n"),
            ("sub/local.py", ""),
            ("sub/other.py", ""),
            ("sub/ignored.py", ""),
            ("sub/out/y.py", ""),
        ];
        for (rel, body) in files {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        if git {
            std::fs::create_dir_all(dir.join(".git")).unwrap();
        }
        dir
    }

    fn walk(root: &Path, gitignore: bool) -> Vec<String> {
        collect(root, &[], &|_| true, &|_| None, gitignore)
            .0
            .into_iter()
            .map(|c| c.rel)
            .filter(|r| r.ends_with(".py"))
            .collect()
    }

    #[test]
    fn gitignore_is_applied_at_every_level_inside_a_repository() {
        let root = tree("git", true);
        assert_eq!(
            walk(&root, true),
            [
                ".hidden/x.py",
                "keep.gen.py",
                "kept.py",
                "sub/other.py",
                "sub/out/y.py"
            ]
        );
        // Scanning a subdirectory still applies the parent's .gitignore.
        assert_eq!(walk(&root.join("sub"), true), ["other.py", "out/y.py"]);
        // --no-gitignore reads everything.
        assert_eq!(walk(&root, false).len(), 10);
        assert!(in_git_repository(&root) && in_git_repository(&root.join("sub")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn gitignore_outside_a_repository_has_no_effect() {
        let root = tree("nogit", false);
        assert_eq!(walk(&root, true).len(), 10);
        assert!(!in_git_repository(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn classifies_by_extension_and_name() {
        assert_eq!(classify(Path::new("a/b.py")), Some(FileKind::Code));
        assert_eq!(classify(Path::new("a/Dockerfile")), Some(FileKind::Code));
        assert_eq!(classify(Path::new("nginx.conf")), Some(FileKind::Config));
        // Site files without an extension, and configuration templates.
        assert_eq!(
            classify(Path::new("nginx/sites-available/default")),
            Some(FileKind::Config)
        );
        assert_eq!(
            classify(Path::new("apache2/sites-enabled/example.org")),
            Some(FileKind::Config)
        );
        assert_eq!(classify(Path::new("bin/run")), None);
        assert_eq!(
            classify(Path::new("roles/web/templates/nginx.conf.j2")),
            Some(FileKind::Config)
        );
        assert_eq!(
            classify(Path::new("haproxy.cfg.tmpl")),
            Some(FileKind::Config)
        );
        assert_eq!(classify(Path::new("a/.env.j2")), Some(FileKind::Config));
        // Templates of code, keys and pages are not configuration.
        assert_eq!(classify(Path::new("app.py.j2")), None);
        assert_eq!(classify(Path::new("key.pem.j2")), None);
        assert_eq!(classify(Path::new("page.html.tpl")), None);
        assert_eq!(classify(Path::new("x.tpl")), None);
        assert_eq!(classify(Path::new(".env")), Some(FileKind::Config));
        assert_eq!(classify(Path::new("certs/ca.PEM")), Some(FileKind::Keys));
        assert_eq!(classify(Path::new("keys/jwks.jwks")), Some(FileKind::Keys));
        assert_eq!(
            classify(Path::new("home/.ssh/id_ed25519")),
            Some(FileKind::Keys)
        );
        assert_eq!(
            classify(Path::new(".ssh/authorized_keys")),
            Some(FileKind::Keys)
        );
        assert_eq!(classify(Path::new("id_rsa_backup")), None);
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
        // Lockfiles with the extension of a configuration file.
        for lock in [
            "package-lock.json",
            "web/npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "src/App/packages.lock.json",
            "conda-lock.yml",
        ] {
            assert_eq!(classify(Path::new(lock)), None, "{lock}");
        }
        assert_eq!(classify(Path::new("package.json")), Some(FileKind::Config));
        assert_eq!(
            classify(Path::new("deploy/redis-lock.yaml")),
            Some(FileKind::Config)
        );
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
            "src/agreement/public_key_tests.rs",
            "button.test.tsx",
            "api.spec.ts",
            "src/CryptoTest.java",
            "src/CryptoTests.cs",
        ] {
            assert!(is_test_path(p), "{p} should be a test path");
        }
        for p in [
            "src/crypto.py",
            "src/contests.rs",
            "latest.py",
            "contest/main.go",
            "src/attestation.rs",
            "docs/testing.md",
        ] {
            assert!(!is_test_path(p), "{p} should not be a test path");
        }
    }

    #[test]
    fn translation_paths() {
        for p in [
            "src/locales/en.json",
            "config/locales/pt-BR.yml",
            "public/_locales/en/messages.json",
            "app/i18n/checkout.yaml",
            "web/translations/messages.en.yaml",
        ] {
            assert!(is_translation_path(p), "{p}");
        }
        for p in [
            "src/settings.json",
            "locales.json",
            "src/language/server.yml",
            "lang/go/settings.yaml",
            "config/tls.yml",
        ] {
            assert!(!is_translation_path(p), "{p}");
        }
    }

    #[test]
    fn contexts_from_paths() {
        let cases = [
            ("src/crypto.py", Context::Production),
            ("crypto.py", Context::Production),
            ("src/docs.py", Context::Production),
            ("src/examples.rs", Context::Production),
            ("contest/main.go", Context::Production),
            ("tests/a.py", Context::Test),
            ("pkg/fixtures/k.pem", Context::Test),
            ("api.spec.ts", Context::Test),
            ("third_party/lib/x.c", Context::Vendor),
            ("src/third-party/y.js", Context::Vendor),
            ("third_party/lib/tests/t.c", Context::Vendor),
            ("examples/client/main.go", Context::Example),
            ("samples/a.py", Context::Example),
            ("examples/tests/a.py", Context::Test),
            ("docs/snippets/tls.py", Context::Docs),
            ("doc/conf.py", Context::Docs),
            ("docs/examples/a.py", Context::Example),
        ];
        for (p, c) in cases {
            assert_eq!(path_context(p), c, "{p}");
        }
    }

    #[test]
    fn generated_headers() {
        for text in [
            "// Code generated by protoc-gen-go. DO NOT EDIT.\npackage pb\n",
            "# @generated by a tool\nx = 1\n",
            "/*\n * This file is automatically generated.\n */\n",
            "#!/usr/bin/env python\n# -*- coding: utf-8 -*-\n# Auto-generated from schema.json\n",
            "-- generated by the migration tool\n",
        ] {
            assert!(has_generated_header(text), "{text}");
        }
        for text in [
            "fn main() {}\n",
            "// Keys are generated at startup.\n",
            "let generated_by = user; // generated by hand\n",
            "x = 'generated by'\n",
            &format!(
                "{}// Code generated by a tool. DO NOT EDIT.\n",
                "\n".repeat(10)
            ),
        ] {
            assert!(!has_generated_header(text), "{text}");
        }
    }

    #[test]
    fn relative_uses_forward_slashes() {
        let root = Path::new("/r");
        assert_eq!(relative(root, Path::new("/r/a/b.rs")), "a/b.rs");
    }
}
