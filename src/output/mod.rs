// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Report writers: Markdown, JSON, CSV and SVG.
//!
//! | Command | md             | json            | csv                    | svg            |
//! |---------|----------------|-----------------|------------------------|----------------|
//! | `scan`  | `report.md`    | `findings.json` | `findings.csv`         | (not offered)  |
//! | `tls`   | `tls-report.md`| `tls.json`      | `tls-measurements.csv` | `readiness.svg`|

pub mod csv;
pub mod json;
pub mod md;
pub mod svg;

use std::path::{Path, PathBuf};

use crate::i18n::Lang;
use crate::model::{Finding, Severity};
use crate::tls::{CategoryRow, HostSummary, Measurement};

/// Output format selectable with `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum Format {
    /// Markdown report for humans.
    Md,
    /// Stable JSON for automation.
    Json,
    /// CSV, one row per finding (scan) or per measurement (tls).
    Csv,
    /// SVG readiness chart (tls only).
    Svg,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Md => "md",
            Format::Json => "json",
            Format::Csv => "csv",
            Format::Svg => "svg",
        }
    }
}

/// File names, so documentation and tests share one source.
pub mod files {
    pub const SCAN_MD: &str = "report.md";
    pub const SCAN_JSON: &str = "findings.json";
    pub const SCAN_CSV: &str = "findings.csv";
    pub const TLS_MD: &str = "tls-report.md";
    pub const TLS_JSON: &str = "tls.json";
    pub const TLS_CSV: &str = "tls-measurements.csv";
    pub const TLS_SVG: &str = "readiness.svg";
}

/// Version of the JSON layout. Bumped only on breaking changes.
pub const SCHEMA_VERSION: u32 = 1;

/// The English disclaimer carried by every machine-readable report.
pub const DISCLAIMER: &str =
    "Pattern-based detection with false positives; not a certification or audit.";

/// Maximum findings listed in a Markdown report; JSON and CSV carry all.
pub const MD_MAX_FINDINGS: usize = 500;

/// Everything a scan report needs.
#[derive(Debug)]
pub struct ScanReport<'a> {
    /// Scan root as the user gave it.
    pub root: &'a str,
    pub generated_at: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub files_ignored: usize,
    pub findings_ignored: usize,
    pub duration_secs: f64,
    pub findings: &'a [Finding],
}

/// Everything a TLS report needs.
#[derive(Debug)]
pub struct TlsReport<'a> {
    pub generated_at: String,
    pub rounds: u32,
    pub offered_groups: &'a [&'a str],
    pub summaries: &'a [HostSummary],
    pub categories: Vec<CategoryRow>,
    pub measurements: &'a [Measurement],
    pub findings: &'a [Finding],
    pub duration_secs: f64,
}

/// Count findings per severity, in `Severity::ALL` order.
pub fn severity_counts(findings: &[Finding]) -> [(Severity, usize); 4] {
    Severity::ALL.map(|s| (s, findings.iter().filter(|f| f.severity == s).count()))
}

fn write(out: &Path, name: &str, body: &str, written: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let p = out.join(name);
    std::fs::write(&p, body)?;
    written.push(p);
    Ok(())
}

/// Write the scan report in the requested formats. Returns the files written.
pub fn write_scan(
    r: &ScanReport<'_>,
    formats: &[Format],
    out: &Path,
    lang: Lang,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(out)?;
    let mut written = Vec::new();
    for f in dedup(formats) {
        match f {
            Format::Md => write(out, files::SCAN_MD, &md::scan(r, lang), &mut written)?,
            Format::Json => write(out, files::SCAN_JSON, &json::scan(r), &mut written)?,
            Format::Csv => write(
                out,
                files::SCAN_CSV,
                &csv::findings(r.findings)?,
                &mut written,
            )?,
            Format::Svg => {}
        }
    }
    Ok(written)
}

/// Write the TLS report in the requested formats. Returns the files written.
pub fn write_tls(
    r: &TlsReport<'_>,
    formats: &[Format],
    out: &Path,
    lang: Lang,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(out)?;
    let mut written = Vec::new();
    for f in dedup(formats) {
        match f {
            Format::Md => write(out, files::TLS_MD, &md::tls(r, lang), &mut written)?,
            Format::Json => write(out, files::TLS_JSON, &json::tls(r), &mut written)?,
            Format::Csv => write(
                out,
                files::TLS_CSV,
                &csv::measurements(r.measurements)?,
                &mut written,
            )?,
            Format::Svg => write(out, files::TLS_SVG, &svg::readiness(r, lang), &mut written)?,
        }
    }
    Ok(written)
}

fn dedup(formats: &[Format]) -> Vec<Format> {
    let mut v: Vec<Format> = Vec::new();
    for f in formats {
        if !v.contains(f) {
            v.push(*f);
        }
    }
    v
}
