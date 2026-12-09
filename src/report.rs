// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Reading behind `scoras-pqc report`: the JSON files that earlier runs of
//! `scan`, `tls` and `cert` wrote into a directory, merged into one set of
//! findings and endpoints.
//!
//! Read-only and offline: nothing is written here and nothing is opened but
//! the files in the directory. `scan` and `cert` share one JSON layout
//! (`kind: "scan"`); `tls` has its own (`kind: "tls"`). Any other `.json`
//! file (a CBOM, a baseline, a previous consolidated report) is skipped and
//! listed, not read as input.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::model::Finding;
use crate::output::SCHEMA_VERSION;
use crate::tls::HostSummary;

/// What an input file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// `findings.json` of `scan` or `cert`.
    Scan,
    /// `tls.json`.
    Tls,
}

impl InputKind {
    pub fn as_str(self) -> &'static str {
        match self {
            InputKind::Scan => "scan",
            InputKind::Tls => "tls",
        }
    }
}

/// An input file that was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// File name inside the directory.
    pub file: String,
    pub kind: InputKind,
    /// `generated_at` of the run that wrote it.
    pub generated_at: String,
    /// Findings the file contributed to the merged set.
    pub findings: usize,
    /// Endpoints the file contributed (`tls` only).
    pub endpoints: usize,
}

/// A `.json` file that is not an input, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub file: String,
    pub reason: String,
}

/// The merged contents of a directory.
#[derive(Debug)]
pub struct Merged {
    pub inputs: Vec<Input>,
    pub skipped: Vec<Skipped>,
    /// The latest `generated_at` among the inputs. The report is a function
    /// of its inputs, so the same directory always gives the same bytes.
    pub generated_at: String,
    /// Findings of every `scan` and `cert` input and of the `tls` endpoints
    /// that were kept, in report order.
    pub findings: Vec<Finding>,
    /// One summary per endpoint, ordered by category, host and port.
    pub endpoints: Vec<HostSummary>,
}

/// Why a directory could not be read.
#[derive(Debug)]
pub enum Error {
    NotADirectory(PathBuf),
    Io(PathBuf, std::io::Error),
    Invalid { file: String, reason: String },
    NoInput { dir: PathBuf, skipped: Vec<Skipped> },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotADirectory(p) => write!(f, "{}: not a directory", p.display()),
            Error::Io(p, e) => write!(f, "cannot read {}: {e}", p.display()),
            Error::Invalid { file, reason } => write!(f, "{file}: {reason}"),
            Error::NoInput { dir, skipped } => {
                write!(
                    f,
                    "{}: no scan, tls or cert JSON found (run `scan`, `tls` or `cert` with \
                     --format json first)",
                    dir.display()
                )?;
                for s in skipped {
                    write!(f, "\n  skipped {}: {}", s.file, s.reason)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {}

#[derive(Deserialize)]
struct ScanFile {
    #[serde(default)]
    generated_at: String,
    #[serde(default)]
    root: String,
    findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct TlsFile {
    #[serde(default)]
    generated_at: String,
    endpoints: Vec<HostSummary>,
    findings: Vec<Finding>,
}

enum Parsed {
    Scan(ScanFile),
    Tls(TlsFile),
}

fn invalid(file: &str, reason: impl fmt::Display) -> Error {
    Error::Invalid {
        file: file.to_string(),
        reason: reason.to_string(),
    }
}

/// Parse one file. `Ok(Err(reason))` is a file to skip.
fn parse(name: &str, text: &str) -> Result<Result<Parsed, String>, Error> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| invalid(name, format!("not valid JSON: {e}")))?;
    let Some(kind) = value.get("kind").and_then(Value::as_str) else {
        return Ok(Err("not a Scoras PQC JSON report".into()));
    };
    let kind = kind.to_string();
    if kind != "scan" && kind != "tls" {
        return Ok(Err(format!("`{kind}` is not a scan, tls or cert report")));
    }
    match value.get("schema_version").and_then(Value::as_u64) {
        Some(v) if v == u64::from(SCHEMA_VERSION) => {}
        other => {
            return Err(invalid(
                name,
                format!(
                    "schema_version {} is not supported (this build reads {SCHEMA_VERSION})",
                    other.map_or("missing".to_string(), |v| v.to_string())
                ),
            ));
        }
    }
    let parsed = if kind == "scan" {
        serde_json::from_value(value).map(Parsed::Scan)
    } else {
        serde_json::from_value(value).map(Parsed::Tls)
    };
    parsed
        .map(Ok)
        .map_err(|e| invalid(name, format!("not a valid {kind} report: {e}")))
}

struct ScanRun {
    input: usize,
    root: String,
    generated_at: String,
    findings: Vec<Finding>,
}

struct TlsRun {
    input: usize,
    generated_at: String,
    endpoints: Vec<HostSummary>,
    findings: Vec<Finding>,
}

/// Read every `.json` file directly inside `dir`, in name order.
pub fn load(dir: &Path) -> Result<Merged, Error> {
    if !dir.is_dir() {
        return Err(Error::NotADirectory(dir.to_path_buf()));
    }
    let io = |e| Error::Io(dir.to_path_buf(), e);
    let mut names: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_json = Path::new(&name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if is_json && entry.path().is_file() {
            names.push(name);
        }
    }
    names.sort();

    let mut inputs: Vec<Input> = Vec::new();
    let mut skipped: Vec<Skipped> = Vec::new();
    let mut scans: Vec<ScanRun> = Vec::new();
    let mut tlss: Vec<TlsRun> = Vec::new();
    for name in names {
        let path = dir.join(&name);
        let bytes = std::fs::read(&path).map_err(|e| Error::Io(path.clone(), e))?;
        let text = String::from_utf8(bytes).map_err(|_| invalid(&name, "not valid UTF-8"))?;
        match parse(&name, &text)? {
            Err(reason) => skipped.push(Skipped { file: name, reason }),
            Ok(Parsed::Scan(s)) => {
                inputs.push(Input {
                    file: name,
                    kind: InputKind::Scan,
                    generated_at: s.generated_at.clone(),
                    findings: 0,
                    endpoints: 0,
                });
                scans.push(ScanRun {
                    input: inputs.len() - 1,
                    root: s.root,
                    generated_at: s.generated_at,
                    findings: s.findings,
                });
            }
            Ok(Parsed::Tls(t)) => {
                inputs.push(Input {
                    file: name,
                    kind: InputKind::Tls,
                    generated_at: t.generated_at.clone(),
                    findings: 0,
                    endpoints: 0,
                });
                tlss.push(TlsRun {
                    input: inputs.len() - 1,
                    generated_at: t.generated_at,
                    endpoints: t.endpoints,
                    findings: t.findings,
                });
            }
        }
    }
    if inputs.is_empty() {
        return Err(Error::NoInput {
            dir: dir.to_path_buf(),
            skipped,
        });
    }

    let mut findings: Vec<Finding> = Vec::new();
    // Two scans of the same target describe the same tree at two times: the
    // later one stands in for the earlier.
    let mut latest: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, s) in scans.iter().enumerate() {
        let slot = latest.entry(s.root.as_str()).or_insert(i);
        if (&s.generated_at, i) >= (&scans[*slot].generated_at, *slot) {
            *slot = i;
        }
    }
    for (i, s) in scans.iter().enumerate() {
        let winner = latest[s.root.as_str()];
        if winner != i {
            skipped.push(Skipped {
                file: inputs[s.input].file.clone(),
                reason: format!(
                    "superseded by a later run on the same target (`{}`)",
                    inputs[scans[winner].input].file
                ),
            });
            continue;
        }
        inputs[s.input].findings = s.findings.len();
        findings.extend(s.findings.iter().cloned());
    }
    // Per endpoint, the latest measurement.
    let mut best: BTreeMap<(String, u16), usize> = BTreeMap::new();
    for (i, t) in tlss.iter().enumerate() {
        for e in &t.endpoints {
            let slot = best.entry((e.host.clone(), e.port)).or_insert(i);
            if (&t.generated_at, i) >= (&tlss[*slot].generated_at, *slot) {
                *slot = i;
            }
        }
    }
    let mut endpoints: Vec<HostSummary> = Vec::new();
    for (i, t) in tlss.iter().enumerate() {
        let wins = |host: &str, port: u16| best.get(&(host.to_string(), port)) == Some(&i);
        for e in t.endpoints.iter().filter(|e| wins(&e.host, e.port)) {
            endpoints.push(e.clone());
            inputs[t.input].endpoints += 1;
        }
        for f in &t.findings {
            let keep = match (&f.host, f.port) {
                (Some(h), Some(p)) => wins(h, p),
                _ => true,
            };
            if keep {
                findings.push(f.clone());
                inputs[t.input].findings += 1;
            }
        }
    }
    endpoints.sort_by(|a, b| (&a.category, &a.host, a.port).cmp(&(&b.category, &b.host, b.port)));
    crate::scan::sort_findings(&mut findings);
    skipped.sort_by(|a, b| a.file.cmp(&b.file));
    let generated_at = inputs
        .iter()
        .map(|i| i.generated_at.as_str())
        .max()
        .unwrap_or_default()
        .to_string();
    Ok(Merged {
        inputs,
        skipped,
        generated_at,
        findings,
        endpoints,
    })
}
