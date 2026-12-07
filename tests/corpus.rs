// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The labelled corpus (`corpus/`, see `corpus/README.md`): small synthetic
//! projects in which every line the scanner reports, or should report, has a
//! label written by hand. A label says what is true of the line, not what
//! the scanner does with it, so the corpus measures the scanner.
//!
//! These tests keep the corpus sound: every label points to one line of a
//! file the scanner reads, and every finding of the scanner in a corpus
//! project has a label. They do not require the scanner to agree with the
//! labels: where it does not, the difference is the measurement. Print it
//! with:
//!
//! ```sh
//! cargo test --test corpus -- --nocapture
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use scoras_pqc::catalog::RULES;
use scoras_pqc::model::Severity;
use scoras_pqc::scan::{self, ScanOptions, walk};
use serde::Deserialize;

/// Rules produced by the live `tls` probe rather than by `scan`.
const LIVE_RULES: &[&str] = &[
    "tls-no-hybrid-kex",
    "tls-hybrid-kex",
    "tls-certificate-expiring",
    "tls-unreachable",
];

/// The sets of the corpus, each a directory of `corpus/`.
const SETS: &[&str] = &["calibration"];

/// What is true of a labelled line, for one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    /// A weakness, a quantum-vulnerable use or an exposed secret: to be
    /// reported above info.
    Problem,
    /// A real use that is not a weakness (a checksum, a post-quantum
    /// algorithm): to be reported at info.
    Inventory,
    /// Nothing to report: a trap.
    None,
    /// Reporting it is neither required nor wrong; left out of the score.
    Either,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Label {
    /// The line: the one whose text, without the indentation, is exactly
    /// this, or else the one that contains it. One line of the file only.
    /// Absent for a label about the file as a whole.
    at: Option<String>,
    /// A rule id, or `*` for every rule (with `either` only).
    rule: String,
    verdict: Verdict,
    why: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLabels {
    path: String,
    labels: Vec<Label>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Labels {
    description: String,
    #[serde(rename = "file")]
    files: Vec<FileLabels>,
}

/// A label with its anchor resolved to a line.
#[derive(Debug, Clone)]
struct Resolved {
    file: String,
    line: Option<usize>,
    rule: String,
    verdict: Verdict,
    why: String,
}

/// What the scanner did with a file, line and rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reported {
    Problem,
    Inventory,
    Nothing,
}

/// The comparison of one label with the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    /// A problem, reported as one.
    Found,
    /// A problem, not reported or reported at info.
    Missed,
    /// Not a problem, reported as one.
    FalseAlarm,
    /// An inventory entry, reported at info.
    Listed,
    /// An inventory entry, not reported.
    NotListed,
    /// Nothing to report, reported at info.
    FalseEntry,
    /// Nothing to report, nothing reported.
    Quiet,
}

fn outcome(verdict: Verdict, reported: Reported) -> Option<Outcome> {
    Some(match (verdict, reported) {
        (Verdict::Either, _) => return None,
        (Verdict::Problem, Reported::Problem) => Outcome::Found,
        (Verdict::Problem, _) => Outcome::Missed,
        (_, Reported::Problem) => Outcome::FalseAlarm,
        (Verdict::Inventory, Reported::Inventory) => Outcome::Listed,
        (Verdict::Inventory, Reported::Nothing) => Outcome::NotListed,
        (Verdict::None, Reported::Inventory) => Outcome::FalseEntry,
        (Verdict::None, Reported::Nothing) => Outcome::Quiet,
    })
}

/// One scored label.
#[derive(Debug, Clone)]
struct Scored {
    set: &'static str,
    project: String,
    label: Resolved,
    reported: Reported,
    outcome: Outcome,
}

struct Project {
    set: &'static str,
    name: String,
    root: PathBuf,
    labels: Vec<Resolved>,
}

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus")
}

fn static_rules() -> BTreeSet<&'static str> {
    RULES
        .iter()
        .map(|r| r.id)
        .filter(|id| !LIVE_RULES.contains(id))
        .collect()
}

/// The language of a file of the corpus, for the breakdown by language.
fn language(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or_default();
    match ext {
        "py" => "Python",
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => "JavaScript and TypeScript",
        "go" => "Go",
        "java" => "Java",
        "c" | "h" | "cc" | "cpp" => "C and C++",
        "rs" => "Rust",
        "sh" | "bash" => "Shell",
        "pub" | "jwks" | "jwk" => "Key files",
        _ => "Configuration",
    }
}

/// Reads the projects of a set, with every problem found in the labels.
fn load(set: &'static str, problems: &mut Vec<String>) -> Vec<Project> {
    let dir = corpus().join(set);
    let rules = static_rules();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut trees: BTreeSet<String> = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            trees.insert(name);
        } else if let Some(stem) = name.strip_suffix(".toml") {
            names.insert(stem.to_string());
        } else {
            problems.push(format!("{set}/{name}: neither a project nor its labels"));
        }
    }
    for only in names.symmetric_difference(&trees) {
        problems.push(format!(
            "{set}/{only}: a project needs both the directory and `{only}.toml`"
        ));
    }
    let mut out = Vec::new();
    for name in names.intersection(&trees) {
        let root = dir.join(name);
        let file = dir.join(format!("{name}.toml"));
        let text = std::fs::read_to_string(&file).unwrap();
        let labels: Labels = match toml::from_str(&text) {
            Ok(l) => l,
            Err(e) => {
                problems.push(format!("{set}/{name}.toml: {e}"));
                continue;
            }
        };
        if labels.description.trim().is_empty() {
            problems.push(format!("{set}/{name}.toml: empty description"));
        }
        let mut resolved = Vec::new();
        let mut seen: BTreeSet<(String, Option<usize>, String)> = BTreeSet::new();
        let mut paths: BTreeSet<&str> = BTreeSet::new();
        for f in &labels.files {
            let at = format!("{set}/{name}/{}", f.path);
            if !paths.insert(&f.path) {
                problems.push(format!("{at}: listed twice"));
            }
            let path = root.join(&f.path);
            let Ok(source) = std::fs::read_to_string(&path) else {
                problems.push(format!("{at}: no such file"));
                continue;
            };
            if walk::classify(&path).is_none() {
                problems.push(format!("{at}: not a file the scanner reads"));
            }
            for l in &f.labels {
                let line = match &l.at {
                    None => None,
                    Some(anchor) => {
                        let lines = |exact: bool| -> Vec<usize> {
                            source
                                .lines()
                                .enumerate()
                                .filter(|(_, text)| {
                                    if exact {
                                        text.trim() == anchor.trim()
                                    } else {
                                        text.contains(anchor.as_str())
                                    }
                                })
                                .map(|(n, _)| n + 1)
                                .collect()
                        };
                        let mut hits = lines(true);
                        if hits.is_empty() {
                            hits = lines(false);
                        }
                        if hits.len() != 1 {
                            problems.push(format!(
                                "{at}: `{anchor}` is in {} lines, it must be in one",
                                hits.len()
                            ));
                            continue;
                        }
                        Some(hits[0])
                    }
                };
                if l.rule == "*" {
                    if l.verdict != Verdict::Either {
                        problems.push(format!("{at}: `*` goes with `either` only"));
                    }
                } else if !rules.contains(l.rule.as_str()) {
                    problems.push(format!("{at}: `{}` is not a rule of `scan`", l.rule));
                }
                if l.why.trim().is_empty() {
                    problems.push(format!("{at}: a label without `why`"));
                }
                if !seen.insert((f.path.clone(), line, l.rule.clone())) {
                    problems.push(format!(
                        "{at}: two labels for `{}` on the same line",
                        l.rule
                    ));
                }
                resolved.push(Resolved {
                    file: f.path.clone(),
                    line,
                    rule: l.rule.clone(),
                    verdict: l.verdict,
                    why: l.why.clone(),
                });
            }
        }
        out.push(Project {
            set,
            name: name.clone(),
            root,
            labels: resolved,
        });
    }
    out
}

/// Scans a project and compares every finding with its label. Findings
/// without a label go to `unlabelled`.
fn score(project: &Project, unlabelled: &mut Vec<String>) -> Vec<Scored> {
    let options = ScanOptions {
        // The same result inside and outside a Git checkout.
        gitignore: false,
        ..ScanOptions::default()
    };
    let result = scan::scan(&project.root, &options).expect("corpus scan");
    // The most severe finding of each file, line and rule.
    let mut reported: BTreeMap<(String, Option<usize>, String), Reported> = BTreeMap::new();
    for f in &result.findings {
        let key = (f.file.clone().unwrap_or_default(), f.line, f.rule.clone());
        let now = if f.severity == Severity::Info {
            Reported::Inventory
        } else {
            Reported::Problem
        };
        let entry = reported.entry(key).or_insert(now);
        if now == Reported::Problem {
            *entry = now;
        }
    }
    let by_key: BTreeMap<(&str, Option<usize>, &str), &Resolved> = project
        .labels
        .iter()
        .map(|l| ((l.file.as_str(), l.line, l.rule.as_str()), l))
        .collect();
    for (file, line, rule) in reported.keys() {
        let exact = by_key.contains_key(&(file.as_str(), *line, rule.as_str()));
        let any = by_key.contains_key(&(file.as_str(), *line, "*"));
        if !exact && !any {
            let evidence = result
                .findings
                .iter()
                .find(|f| {
                    f.file.as_deref() == Some(file.as_str()) && f.line == *line && f.rule == *rule
                })
                .map(|f| format!("{:?} {}", f.severity, f.evidence))
                .unwrap_or_default();
            unlabelled.push(format!(
                "{}/{}/{file}:{} {rule}: {evidence}",
                project.set,
                project.name,
                line.map_or_else(|| "file".to_string(), |n| n.to_string()),
            ));
        }
    }
    project
        .labels
        .iter()
        .filter_map(|l| {
            let now = reported
                .get(&(l.file.clone(), l.line, l.rule.clone()))
                .copied()
                .unwrap_or(Reported::Nothing);
            Some(Scored {
                set: project.set,
                project: project.name.clone(),
                label: l.clone(),
                reported: now,
                outcome: outcome(l.verdict, now)?,
            })
        })
        .collect()
}

/// Counts of the outcomes of a group of labels.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tally {
    found: usize,
    missed: usize,
    false_alarms: usize,
    listed: usize,
    not_listed: usize,
    false_entries: usize,
    quiet: usize,
}

impl Tally {
    fn add(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Found => self.found += 1,
            Outcome::Missed => self.missed += 1,
            Outcome::FalseAlarm => self.false_alarms += 1,
            Outcome::Listed => self.listed += 1,
            Outcome::NotListed => self.not_listed += 1,
            Outcome::FalseEntry => self.false_entries += 1,
            Outcome::Quiet => self.quiet += 1,
        }
    }

    /// Of the findings reported as a problem, the share that is one.
    fn precision(&self) -> Option<f64> {
        ratio(self.found, self.found + self.false_alarms)
    }

    /// Of the problems in the corpus, the share that is reported as one.
    fn recall(&self) -> Option<f64> {
        ratio(self.found, self.found + self.missed)
    }
}

fn ratio(part: usize, whole: usize) -> Option<f64> {
    (whole > 0).then(|| part as f64 / whole as f64)
}

fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "n/a".to_string(), |v| format!("{:.0}%", v * 100.0))
}

fn tally<'a, K: Ord>(scored: &'a [Scored], key: impl Fn(&'a Scored) -> K) -> BTreeMap<K, Tally> {
    let mut out: BTreeMap<K, Tally> = BTreeMap::new();
    for s in scored {
        out.entry(key(s)).or_default().add(s.outcome);
    }
    out
}

fn table<K: std::fmt::Display>(title: &str, rows: &BTreeMap<K, Tally>) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{title:<36} {:>5} {:>6} {:>6} {:>9} {:>6}   inventory: listed / not listed / false",
        "found", "missed", "false", "precision", "recall"
    );
    for (name, t) in rows {
        let _ = writeln!(
            s,
            "{:<36} {:>5} {:>6} {:>6} {:>9} {:>6}   {} / {} / {}",
            name.to_string(),
            t.found,
            t.missed,
            t.false_alarms,
            percent(t.precision()),
            percent(t.recall()),
            t.listed,
            t.not_listed,
            t.false_entries,
        );
    }
    s
}

fn all(problems: &mut Vec<String>, unlabelled: &mut Vec<String>) -> Vec<Scored> {
    SETS.iter()
        .flat_map(|set| load(set, problems))
        .flat_map(|p| score(&p, unlabelled))
        .collect()
}

#[test]
fn labels_are_sound() {
    let mut problems = Vec::new();
    let projects: Vec<Project> = SETS.iter().flat_map(|s| load(s, &mut problems)).collect();
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
    assert!(!projects.is_empty());
    for p in &projects {
        assert!(!p.labels.is_empty(), "{}/{} has no label", p.set, p.name);
    }
}

#[test]
fn every_finding_in_the_corpus_is_labelled() {
    let mut problems = Vec::new();
    let mut unlabelled = Vec::new();
    all(&mut problems, &mut unlabelled);
    assert!(
        unlabelled.is_empty(),
        "findings without a label; say in the labels what is true of each line:\n{}",
        unlabelled.join("\n")
    );
}

#[test]
fn every_static_rule_is_in_the_corpus() {
    let mut problems = Vec::new();
    let labelled: BTreeSet<String> = SETS
        .iter()
        .flat_map(|s| load(s, &mut problems))
        .flat_map(|p| p.labels)
        .filter(|l| l.verdict != Verdict::Either)
        .map(|l| l.rule)
        .collect();
    let missing: Vec<&str> = static_rules()
        .into_iter()
        .filter(|r| !labelled.contains(*r))
        .collect();
    assert!(missing.is_empty(), "rules with no label: {missing:?}");
}

#[test]
fn the_score_is_printed() {
    let mut problems = Vec::new();
    let mut unlabelled = Vec::new();
    let scored = all(&mut problems, &mut unlabelled);
    for set in SETS {
        let of_set: Vec<Scored> = scored.iter().filter(|s| s.set == *set).cloned().collect();
        println!("\nset `{set}`: {} labels scored", of_set.len());
        println!(
            "{}",
            table("rule", &tally(&of_set, |s| s.label.rule.as_str()))
        );
        println!(
            "{}",
            table("language", &tally(&of_set, |s| language(&s.label.file)))
        );
        println!(
            "{}",
            table("project", &tally(&of_set, |s| s.project.as_str()))
        );
        println!("{}", table("total", &tally(&of_set, |_| "all rules")));
        for s in &of_set {
            let what = match s.outcome {
                Outcome::Missed if s.reported == Reported::Inventory => "info only",
                Outcome::Missed => "missed",
                Outcome::FalseAlarm => "false alarm",
                Outcome::NotListed => "not listed",
                Outcome::FalseEntry => "false entry",
                Outcome::Found | Outcome::Listed | Outcome::Quiet => continue,
            };
            println!(
                "{what:<12} {:<34} {}/{}:{} ({})",
                s.label.rule,
                s.project,
                s.label.file,
                s.label
                    .line
                    .map_or_else(|| "file".to_string(), |n| n.to_string()),
                s.label.why
            );
        }
    }
}

#[test]
fn outcomes_follow_the_verdict() {
    use Outcome::*;
    let cases = [
        (Verdict::Problem, Reported::Problem, Some(Found)),
        (Verdict::Problem, Reported::Inventory, Some(Missed)),
        (Verdict::Problem, Reported::Nothing, Some(Missed)),
        (Verdict::Inventory, Reported::Problem, Some(FalseAlarm)),
        (Verdict::Inventory, Reported::Inventory, Some(Listed)),
        (Verdict::Inventory, Reported::Nothing, Some(NotListed)),
        (Verdict::None, Reported::Problem, Some(FalseAlarm)),
        (Verdict::None, Reported::Inventory, Some(FalseEntry)),
        (Verdict::None, Reported::Nothing, Some(Quiet)),
        (Verdict::Either, Reported::Problem, None),
        (Verdict::Either, Reported::Nothing, None),
    ];
    for (verdict, reported, expected) in cases {
        assert_eq!(
            outcome(verdict, reported),
            expected,
            "{verdict:?} {reported:?}"
        );
    }
    let mut t = Tally::default();
    for o in [Found, Found, Found, Missed, FalseAlarm, Listed, Quiet] {
        t.add(o);
    }
    assert_eq!(percent(t.precision()), "75%");
    assert_eq!(percent(t.recall()), "75%");
    assert_eq!(percent(Tally::default().precision()), "n/a");
}
