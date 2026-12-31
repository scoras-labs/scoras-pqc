// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The READMEs quote the score of the `holdout` set of the corpus. These
//! tests fail when the quoted numbers differ from `docs/ACCURACY.md`, which
//! is generated from the corpus (`tests/corpus.rs`).

use std::path::Path;

use regex::Regex;

fn read(path: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .replace("\r\n", "\n")
}

/// The part of a Markdown file from a heading to the next one of its level.
fn section<'a>(text: &'a str, heading: &str) -> &'a str {
    let level = heading.split(' ').next().unwrap();
    let start = text
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("no section `{heading}`"))
        + 1;
    let body = start + heading.len();
    let end = text[body..]
        .find(&format!("\n{level} "))
        .map_or(text.len(), |i| body + i);
    &text[start..end]
}

/// The rows of the first table of a section, each keyed by column name.
fn rows(section: &str) -> Vec<Vec<(String, String)>> {
    let cells = |line: &str| -> Vec<String> {
        line.trim()
            .trim_matches('|')
            .split('|')
            .map(|c| c.trim().trim_matches('`').to_string())
            .collect()
    };
    let mut lines = section
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'));
    let header = cells(lines.next().expect("a table"));
    lines
        .skip(1)
        .map(|l| header.iter().cloned().zip(cells(l)).collect())
        .collect()
}

fn get<'a>(row: &'a [(String, String)], column: &str) -> &'a str {
    row.iter()
        .find(|(name, _)| name == column)
        .map(|(_, value)| value.as_str())
        .unwrap_or_else(|| panic!("no column `{column}`"))
}

/// The numbers of the holdout set that the READMEs quote.
struct Holdout {
    projects: String,
    files: String,
    precision: String,
    recall: String,
    /// The rule with the most false alarms, and its precision.
    noisiest: (String, String),
}

fn holdout() -> Holdout {
    let text = read("docs/ACCURACY.md");
    let summary = rows(section(&text, "## Summary"));
    let set = summary
        .iter()
        .find(|r| get(r, "Set") == "holdout")
        .expect("a holdout row");
    let rules = rows(section(
        section(&text, "## The `holdout` set"),
        "### By rule",
    ));
    let noisiest = rules
        .iter()
        .max_by_key(|r| get(r, "False alarms").parse::<usize>().expect("a count"))
        .expect("a rule");
    Holdout {
        projects: get(set, "Projects").into(),
        files: get(set, "Files").into(),
        precision: get(set, "Precision").into(),
        recall: get(set, "Recall").into(),
        noisiest: (
            get(noisiest, "Rule").into(),
            get(noisiest, "Precision").into(),
        ),
    }
}

/// Every phrase is in the section, and the section has no other percentage.
fn check(path: &str, heading: &str, phrases: &[String], h: &Holdout) {
    let text = read(path);
    let words: Vec<&str> = section(&text, heading).split_whitespace().collect();
    let limitations = words.join(" ");
    for phrase in phrases {
        assert!(
            limitations.contains(phrase.as_str()),
            "{path}, `{heading}`: expected `{phrase}`, as in docs/ACCURACY.md"
        );
    }
    let known = [&h.precision, &h.recall, &h.noisiest.1];
    for m in Regex::new(r"\d+%").unwrap().find_iter(&limitations) {
        assert!(
            known.iter().any(|k| *k == m.as_str()),
            "{path}, `{heading}`: {} is not a number of docs/ACCURACY.md",
            m.as_str()
        );
    }
}

#[test]
fn the_readme_quotes_the_accuracy_report() {
    let h = holdout();
    let phrases = [
        format!("{} precision and {} recall", h.precision, h.recall),
        format!("{} synthetic projects with {} files", h.projects, h.files),
        format!(
            "`{}` is the rule with the most false positives there ({} precision)",
            h.noisiest.0, h.noisiest.1
        ),
    ];
    check("README.md", "## Limitations", &phrases, &h);
}

#[test]
fn the_portuguese_readme_quotes_the_accuracy_report() {
    let h = holdout();
    let phrases = [
        format!("{} de precisão e {} de recall", h.precision, h.recall),
        format!(
            "{} projetos sintéticos com {} arquivos",
            h.projects, h.files
        ),
        format!(
            "`{}` é a regra com mais falsos positivos ali ({} de precisão)",
            h.noisiest.0, h.noisiest.1
        ),
    ];
    check("docs/pt-BR/README.pt-BR.md", "## Limitações", &phrases, &h);
}
