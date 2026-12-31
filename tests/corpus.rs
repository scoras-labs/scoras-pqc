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
const SETS: &[&str] = &["calibration", "holdout"];

/// What a set is for, as the accuracy document says it.
fn about(set: &str) -> &'static str {
    match set {
        "calibration" => {
            "The rules are corrected against this set: when the scanner is wrong about one of its lines, the rule can be changed until it is right. Its numbers are the best case."
        }
        "holdout" => {
            "This set only measures. Its projects were written and labelled without running the scanner and without reading its source, and no rule is corrected against it. If that ever changes, this document will say so."
        }
        _ => panic!("`{set}` has no description"),
    }
}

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
    /// True for a label written after the scanner was first run on the
    /// project, for a line that it reported and that had no label.
    #[serde(default)]
    late: bool,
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
    late: bool,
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
        "kt" | "kts" => "Kotlin",
        "php" => "PHP",
        "c" | "h" | "cc" | "cpp" => "C and C++",
        "cs" => "C#",
        "rs" => "Rust",
        "sh" | "bash" => "Shell",
        "pub" | "jwks" | "jwk" | "pem" | "crt" | "cer" | "key" | "csr" => "Key files",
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
                    late: l.late,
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

/// Rules that state the same fact about a line: a credential or a key written
/// in a file. A label names one of them (rule 4 of the rules for labelling).
/// A finding of another one on the line, with no label of its own, stands for
/// the rule of the label, so that a label does not have to know which of the
/// names the scanner uses.
const SAME_FACT: &[&str] = &[
    "secret-in-config",
    "hardcoded-secret",
    "hardcoded-key-or-nonce",
    "hardcoded-key-bytes",
];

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
    // A finding with no label of its own, on a line whose label names another
    // rule of the same fact, stands for that label.
    let mut stands_for: BTreeMap<(&str, Option<usize>, &str), Reported> = BTreeMap::new();
    let mut accounted: BTreeSet<(&str, Option<usize>, &str)> = BTreeSet::new();
    for l in &project.labels {
        if !SAME_FACT.contains(&l.rule.as_str())
            || reported.contains_key(&(l.file.clone(), l.line, l.rule.clone()))
        {
            continue;
        }
        for other in SAME_FACT.iter().filter(|r| **r != l.rule) {
            if by_key.contains_key(&(l.file.as_str(), l.line, *other)) {
                continue;
            }
            let Some(now) = reported.get(&(l.file.clone(), l.line, (*other).to_string())) else {
                continue;
            };
            accounted.insert((l.file.as_str(), l.line, *other));
            let entry = stands_for
                .entry((l.file.as_str(), l.line, l.rule.as_str()))
                .or_insert(*now);
            if *now == Reported::Problem {
                *entry = *now;
            }
        }
    }
    for (file, line, rule) in reported.keys() {
        let exact = by_key.contains_key(&(file.as_str(), *line, rule.as_str()));
        let any = by_key.contains_key(&(file.as_str(), *line, "*"));
        let same_fact = accounted.contains(&(file.as_str(), *line, rule.as_str()));
        if !exact && !any && !same_fact {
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
                .or_else(|| stands_for.get(&(l.file.as_str(), l.line, l.rule.as_str())))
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
    (whole > 0).then_some(part as f64 / whole as f64)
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

// ---------------------------------------------------------------- report

/// Today's date in UTC, `YYYY-MM-DD`, from the system clock.
fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Days since 1970-01-01 to a date of the Gregorian calendar.
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

const COLUMNS: &str =
    "Found | Missed | False alarms | Precision | Recall | Listed | Not listed | False entries";

fn cells(t: &Tally) -> String {
    format!(
        "{} | {} | {} | {} | {} | {} | {} | {}",
        t.found,
        t.missed,
        t.false_alarms,
        percent(t.precision()),
        percent(t.recall()),
        t.listed,
        t.not_listed,
        t.false_entries,
    )
}

fn breakdown<K: std::fmt::Display>(s: &mut String, first: &str, rows: &BTreeMap<K, Tally>) {
    let _ = writeln!(s, "| {first} | {COLUMNS} |");
    let _ = writeln!(s, "|---|---|---|---|---|---|---|---|---|");
    for (name, t) in rows {
        let _ = writeln!(s, "| {name} | {} |", cells(t));
    }
    s.push('\n');
}

/// The disagreements of one kind, as a table.
fn disagreements(s: &mut String, title: &str, intro: &str, rows: &[&Scored]) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(s, "#### {title} ({})\n", rows.len());
    let _ = writeln!(s, "{intro}\n");
    let _ = writeln!(s, "| Rule | Language | The line | Where |");
    let _ = writeln!(s, "|---|---|---|---|");
    for r in rows {
        let l = &r.label;
        let path = format!("{}/{}", r.project, l.file);
        let (text, anchor) = match l.line {
            Some(n) => (format!("{path}:{n}"), format!("#L{n}")),
            None => (path.clone(), String::new()),
        };
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | [{text}](../corpus/{}/{path}{anchor}) |",
            l.rule,
            language(&l.file),
            l.why.replace('|', "\\|"),
            r.set,
        );
    }
    s.push('\n');
}

/// `docs/ACCURACY.md`, with the given date.
fn render(date: &str) -> String {
    let mut problems = Vec::new();
    let mut unlabelled = Vec::new();
    let projects: Vec<Project> = SETS.iter().flat_map(|s| load(s, &mut problems)).collect();
    let scored: Vec<Scored> = projects
        .iter()
        .flat_map(|p| score(p, &mut unlabelled))
        .collect();
    let mut s = String::new();
    s.push_str("# Accuracy\n\n");
    s.push_str("<!-- Generated from `corpus/` by `tests/corpus.rs`; do not edit by hand. After changing detection or the corpus run `SCORAS_PQC_BLESS=1 cargo test --test corpus`. -->\n\n");
    let _ = writeln!(
        s,
        "How often `scoras-pqc scan` is right on the [labelled corpus](../corpus/README.md): synthetic projects in which every line that the scanner reports, or should report, has a label written by hand. Measured with Scoras PQC {} on {date}.\n",
        env!("CARGO_PKG_VERSION")
    );
    s.push_str("Detection is pattern-based. It reports things that are not problems and it misses problems; the numbers below say how many on this corpus, and [where](#where-the-scanner-is-wrong). They are not a certification or an audit, and they are not the rate of error on other code (see [Limits](#limits)).\n\n");

    s.push_str("## Reading the numbers\n\n");
    s.push_str("| Term | Meaning |\n|---|---|\n");
    s.push_str("| Found | A line labelled as a problem, reported above `info` |\n");
    s.push_str(
        "| Missed | A line labelled as a problem, not reported or reported at `info` only |\n",
    );
    s.push_str("| False alarm | A line that is not a problem, reported above `info` |\n");
    s.push_str("| Precision | Found / (found + false alarms): of the findings reported as a problem, the share that is one |\n");
    s.push_str("| Recall | Found / (found + missed): of the problems in the corpus, the share that is reported as one |\n");
    s.push_str("| Listed, not listed | A real use that is not a weakness (a checksum, a post-quantum algorithm), reported at `info` or not reported |\n");
    s.push_str("| False entry | A line with nothing to report, reported at `info` |\n");
    s.push_str("| n/a | Nothing to divide by: the rule reported no problem, or the corpus has none for it |\n\n");

    s.push_str("## Summary\n\n");
    let _ = writeln!(s, "| Set | Projects | Files | Labels scored | {COLUMNS} |");
    s.push_str("|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    for set in SETS {
        let of_set: Vec<&Project> = projects.iter().filter(|p| p.set == *set).collect();
        let files: BTreeSet<(&str, &str)> = of_set
            .iter()
            .flat_map(|p| p.labels.iter().map(|l| (p.name.as_str(), l.file.as_str())))
            .collect();
        let mut total = Tally::default();
        let mut count = 0;
        for x in scored.iter().filter(|x| x.set == *set) {
            total.add(x.outcome);
            count += 1;
        }
        let _ = writeln!(
            s,
            "| `{set}` | {} | {} | {count} | {} |",
            of_set.len(),
            files.len(),
            cells(&total)
        );
    }
    s.push('\n');

    for set in SETS {
        let of_set: Vec<Scored> = scored.iter().filter(|x| x.set == *set).cloned().collect();
        let quiet = of_set
            .iter()
            .filter(|x| x.outcome == Outcome::Quiet)
            .count();
        let traps = of_set
            .iter()
            .filter(|x| x.label.verdict == Verdict::None)
            .count();
        let either = projects
            .iter()
            .filter(|p| p.set == *set)
            .flat_map(|p| &p.labels)
            .filter(|l| l.verdict == Verdict::Either)
            .count();
        let late = projects
            .iter()
            .filter(|p| p.set == *set)
            .flat_map(|p| &p.labels)
            .filter(|l| l.late)
            .count();
        let _ = writeln!(s, "## The `{set}` set\n");
        let _ = writeln!(s, "{}\n", about(set));
        let _ = writeln!(
            s,
            "Of the {traps} lines labelled as nothing to report, {quiet} are not reported. {either} more labels are matters of convention (an import, a type in a signature) and are left out of the score.\n"
        );
        if late > 0 {
            // A late label is on a line that the scanner reported, so a late
            // problem is never a miss: the recall without them is the
            // careful reading.
            let mut early = Tally::default();
            for x in of_set.iter().filter(|x| !x.label.late) {
                early.add(x.outcome);
            }
            let _ = writeln!(
                s,
                "{late} of the labels of this set were written after the scanner was first run on it, for lines that it reported and that had no label (`late = true` in the label files). They say what is true of the line, as the others do. A problem labelled that way is found by construction: counting only the labels written before the first run, the recall of this set is {}.\n",
                percent(early.recall())
            );
        }
        s.push_str("### By rule\n\n");
        breakdown(
            &mut s,
            "Rule",
            &tally(&of_set, |x| format!("`{}`", x.label.rule)),
        );
        s.push_str("### By language\n\n");
        breakdown(
            &mut s,
            "Language",
            &tally(&of_set, |x| language(&x.label.file)),
        );
        s.push_str("### Where the scanner is wrong\n\n");
        s.push_str("Every line of this set on which the scanner and the label disagree.\n\n");
        let of = |keep: &dyn Fn(&Scored) -> bool| -> Vec<&Scored> {
            let mut rows: Vec<&Scored> = of_set.iter().filter(|x| keep(x)).collect();
            rows.sort_by(|a, b| {
                (&a.label.rule, &a.project, &a.label.file, a.label.line).cmp(&(
                    &b.label.rule,
                    &b.project,
                    &b.label.file,
                    b.label.line,
                ))
            });
            rows
        };
        disagreements(
            &mut s,
            "Problems not reported",
            "The label says problem and the scanner reports nothing on the line.",
            &of(&|x| x.outcome == Outcome::Missed && x.reported == Reported::Nothing),
        );
        disagreements(
            &mut s,
            "Problems reported at info only",
            "The label says problem and the scanner lists the line as inventory.",
            &of(&|x| x.outcome == Outcome::Missed && x.reported == Reported::Inventory),
        );
        disagreements(
            &mut s,
            "Reported as a problem, and not one",
            "The scanner reports the line above `info`; the label says inventory or nothing.",
            &of(&|x| x.outcome == Outcome::FalseAlarm),
        );
        disagreements(
            &mut s,
            "Inventory entries not listed",
            "The label says inventory and the scanner reports nothing on the line.",
            &of(&|x| x.outcome == Outcome::NotListed),
        );
        disagreements(
            &mut s,
            "Listed, with nothing to list",
            "The scanner reports the line at `info`; the label says nothing to report.",
            &of(&|x| x.outcome == Outcome::FalseEntry),
        );
    }

    s.push_str("## Limits\n\n");
    s.push_str("- The corpus is synthetic and written by the maintainers of the scanner. It has the cases they thought of. The numbers say which known cases work, and whether a version is better or worse than the one before. On other code the scanner meets cases nobody wrote down, so expect it to be wrong more often than here.\n");
    s.push_str("- The rules are corrected against the `calibration` set, so its numbers are the best case. The `holdout` set is the one to read for code the rules were not corrected against. It is synthetic too, and small, and written for this project: code from elsewhere can still be harder.\n");
    s.push_str("- The corpus is small. A rule with five labels moves twenty points with one of them: read the counts before the percentages.\n");
    s.push_str("- A label is about one line and one rule. The severity above `info`, the algorithm named in the finding and the remediation text are not measured.\n");
    s.push_str("- Only `scan` is measured. The rules of the `tls` command come from a handshake and are tested against local servers (`tests/tls_local.rs`).\n");
    s.push_str("- A label is a judgement. [corpus/README.md](../corpus/README.md#rules-for-labelling) has the rules it follows; a label that looks wrong is a welcome issue.\n\n");
    s.push_str("## Reproducing\n\n");
    s.push_str("```sh\ncargo test --test corpus -- --nocapture                # the tables and every disagreement\nSCORAS_PQC_BLESS=1 cargo test --test corpus            # rewrite this document\n```\n\n");
    s.push_str("`tests/corpus.rs` fails when this document and the corpus disagree, so a change in detection that moves a number shows in the same pull request. It also fails when the precision or the recall of the `calibration` set falls below the score recorded in [corpus/baseline.toml](../corpus/baseline.toml) by more than the tolerance set there.\n");
    s
}

#[test]
fn the_accuracy_report_is_up_to_date() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/ACCURACY.md");
    // The date is the day the numbers last changed: compare without it, and
    // without carriage returns, so a CRLF checkout does not fail.
    let date = regex::Regex::new(r" on \d{4}-\d{2}-\d{2}\.").unwrap();
    let actual = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    let actual = date.replace(&actual, " on 0000-00-00.");
    let current = actual == render("0000-00-00");
    if std::env::var_os("SCORAS_PQC_BLESS").is_some() {
        // Nothing but the date would change: keep the date of the numbers.
        if !current {
            std::fs::write(&path, render(&today())).unwrap();
        }
        return;
    }
    assert!(
        current,
        "docs/ACCURACY.md is out of date with the corpus or the scanner; run: SCORAS_PQC_BLESS=1 cargo test --test corpus"
    );
}

#[test]
fn the_date_is_a_date() {
    let d = today();
    let parts: Vec<u32> = d.split('-').map(|p| p.parse().unwrap()).collect();
    assert!(
        parts[0] >= 2026 && (1..=12).contains(&parts[1]) && (1..=31).contains(&parts[2]),
        "{d}"
    );
}

// ----------------------------------------------------------------- floor

/// `corpus/baseline.toml`: the score a set may not fall below.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    /// How far below the recorded score a set may be, in absolute terms
    /// (0.02 is two percentage points).
    tolerance: f64,
    /// The recorded score of each set that has a floor.
    #[serde(rename = "set")]
    sets: BTreeMap<String, Floor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    precision: f64,
    recall: f64,
}

const BASELINE_HEADER: &str = "\
# The score that a set of the corpus may not fall below, beyond the tolerance
# (0.02 is two percentage points). tests/corpus.rs fails when it does.
#
# `SCORAS_PQC_BLESS=1 cargo test --test corpus` raises these numbers when
# detection improves and never lowers them. Accepting a lower score is an
# edit by hand, with the reason in the pull request: the corpus grew, or a
# finding that was counted as right turned out to be wrong.
";

fn baseline_path() -> PathBuf {
    corpus().join("baseline.toml")
}

fn read_baseline() -> Baseline {
    let text = std::fs::read_to_string(baseline_path()).expect("corpus/baseline.toml");
    toml::from_str(&text).expect("corpus/baseline.toml")
}

fn write_baseline(b: &Baseline) {
    let mut s = String::from(BASELINE_HEADER);
    let _ = writeln!(s, "tolerance = {}", b.tolerance);
    for (set, floor) in &b.sets {
        let _ = writeln!(
            s,
            "\n[set.{set}]\nprecision = {:.4}\nrecall = {:.4}",
            floor.precision, floor.recall
        );
    }
    std::fs::write(baseline_path(), s).unwrap();
}

/// The precision and recall of a set now, to four decimal places, as the
/// baseline stores them.
fn score_of(set: &str) -> Floor {
    let mut problems = Vec::new();
    let mut unlabelled = Vec::new();
    let mut total = Tally::default();
    for x in all(&mut problems, &mut unlabelled) {
        if x.set == set {
            total.add(x.outcome);
        }
    }
    let round = |v: Option<f64>| (v.unwrap_or(0.0) * 10_000.0).round() / 10_000.0;
    Floor {
        precision: round(total.precision()),
        recall: round(total.recall()),
    }
}

/// What is wrong with a score, given the recorded one and the tolerance.
fn below(set: &str, now: Floor, recorded: Floor, tolerance: f64) -> Vec<String> {
    let mut out = Vec::new();
    for (name, now, recorded) in [
        ("precision", now.precision, recorded.precision),
        ("recall", now.recall, recorded.recall),
    ] {
        if now < recorded - tolerance - 1e-9 {
            out.push(format!(
                "{set}: {name} is {:.1}%, below the recorded {:.1}% by more than {:.0} points",
                now * 100.0,
                recorded * 100.0,
                tolerance * 100.0
            ));
        }
    }
    out
}

#[test]
fn the_calibration_set_does_not_fall_below_its_baseline() {
    let mut baseline = read_baseline();
    assert!(
        (0.0..=0.1).contains(&baseline.tolerance),
        "tolerance {} is not between 0 and 0.1",
        baseline.tolerance
    );
    assert!(
        baseline.sets.contains_key("calibration"),
        "corpus/baseline.toml has no [set.calibration]"
    );
    let bless = std::env::var_os("SCORAS_PQC_BLESS").is_some();
    let mut failures = Vec::new();
    let mut raised = false;
    for (set, recorded) in &mut baseline.sets {
        assert!(SETS.contains(&set.as_str()), "`{set}` is not a set");
        let now = score_of(set);
        failures.extend(below(set, now, *recorded, baseline.tolerance));
        if bless && (now.precision > recorded.precision || now.recall > recorded.recall) {
            recorded.precision = recorded.precision.max(now.precision);
            recorded.recall = recorded.recall.max(now.recall);
            raised = true;
        }
    }
    if raised {
        write_baseline(&baseline);
    }
    assert!(
        failures.is_empty(),
        "\n{}\nIf the lower score is right, edit corpus/baseline.toml by hand and say why in the pull request.",
        failures.join("\n")
    );
}

#[test]
fn a_score_below_the_tolerance_fails() {
    let recorded = Floor {
        precision: 0.90,
        recall: 0.70,
    };
    let score = |precision, recall| Floor { precision, recall };
    assert!(below("s", score(0.90, 0.70), recorded, 0.02).is_empty());
    assert!(below("s", score(0.95, 0.80), recorded, 0.02).is_empty());
    // Inside the tolerance.
    assert!(below("s", score(0.88, 0.68), recorded, 0.02).is_empty());
    let low = below("s", score(0.87, 0.70), recorded, 0.02);
    assert_eq!(low.len(), 1, "{low:?}");
    assert!(low[0].contains("precision is 87.0%"), "{low:?}");
    let low = below("s", score(0.95, 0.60), recorded, 0.02);
    assert!(low[0].contains("recall is 60.0%"), "{low:?}");
    assert_eq!(below("s", score(0.5, 0.5), recorded, 0.02).len(), 2);
}
