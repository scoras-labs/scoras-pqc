// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Every relative link in the repository's Markdown files must point to a file
//! that exists, and every `#anchor` into a Markdown file must match one of its
//! headings (GitHub slug rules). External URLs are not fetched: tests stay
//! offline.

use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules"];

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                markdown_files(&p, out);
            }
        } else if name.ends_with(".md") {
            out.push(p);
        }
    }
}

/// Lines outside fenced code blocks.
fn prose_lines(text: &str) -> Vec<&str> {
    let mut in_fence = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            lines.push(line);
        }
    }
    lines
}

/// GitHub's heading slug: lowercase, drop punctuation except `-` and `_`,
/// spaces become `-`.
fn slug(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| {
            if c == ' ' {
                Some('-')
            } else if c.is_alphanumeric() || c == '-' || c == '_' {
                Some(c)
            } else {
                None
            }
        })
        .collect()
}

fn anchors(text: &str) -> BTreeSet<String> {
    let explicit = Regex::new(r#"<a\s+(?:id|name)="([^"]+)""#).unwrap();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut set = BTreeSet::new();
    for line in prose_lines(text) {
        if let Some(rest) = line.strip_prefix('#') {
            let h = rest.trim_start_matches('#');
            if h.starts_with(' ') {
                let base = slug(h);
                let n = seen.entry(base.clone()).or_insert(0);
                let s = if *n == 0 {
                    base.clone()
                } else {
                    format!("{base}-{n}")
                };
                *n += 1;
                set.insert(s);
            }
        }
        for c in explicit.captures_iter(line) {
            set.insert(c[1].to_string());
        }
    }
    set
}

#[test]
fn relative_links_and_anchors_resolve() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    markdown_files(root, &mut files);
    files.sort();
    assert!(files.len() > 10, "expected the docs tree, found {files:?}");

    let md_link = Regex::new(r"\]\(([^)\s]+)(?:\s+[^)]*)?\)").unwrap();
    let html_attr = Regex::new(r#"(?:href|src|srcset)="([^"]+)""#).unwrap();
    let mut cache: HashMap<PathBuf, BTreeSet<String>> = HashMap::new();
    let mut broken = Vec::new();

    for file in &files {
        let text = fs::read_to_string(file).unwrap();
        let dir = file.parent().unwrap();
        let rel_file = file.strip_prefix(root).unwrap().display().to_string();
        for line in prose_lines(&text) {
            let targets = md_link
                .captures_iter(line)
                .chain(html_attr.captures_iter(line))
                .map(|c| c[1].to_string());
            for target in targets {
                if target.contains("://") || target.starts_with("mailto:") {
                    continue;
                }
                let (path_part, anchor) = match target.split_once('#') {
                    Some((p, a)) => (p.to_string(), Some(a.to_string())),
                    None => (target.clone(), None),
                };
                let path_part = path_part.split('?').next().unwrap_or("").to_string();
                let resolved = if path_part.is_empty() {
                    file.clone()
                } else {
                    dir.join(&path_part)
                };
                if !resolved.exists() {
                    broken.push(format!("{rel_file}: {target} (missing file)"));
                    continue;
                }
                if let Some(a) = anchor
                    && resolved.extension().is_some_and(|e| e == "md")
                {
                    let set = cache.entry(resolved.clone()).or_insert_with(|| {
                        anchors(&fs::read_to_string(&resolved).unwrap_or_default())
                    });
                    if !set.contains(&a) {
                        broken.push(format!("{rel_file}: {target} (missing anchor)"));
                    }
                }
            }
        }
    }
    assert!(
        broken.is_empty(),
        "broken links:\n  {}",
        broken.join("\n  ")
    );
}

#[test]
fn slug_matches_github() {
    assert_eq!(slug("Quick start"), "quick-start");
    assert_eq!(
        slug("`scan`: inventory a source tree"),
        "scan-inventory-a-source-tree"
    );
    assert_eq!(
        slug("Ignoring findings (.pqcignore)"),
        "ignoring-findings-pqcignore"
    );
    assert_eq!(
        slug("Severity, priority and `--fail-on`"),
        "severity-priority-and---fail-on"
    );
    assert_eq!(slug("Início rápido"), "início-rápido");
}
