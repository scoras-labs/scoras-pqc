// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Report writers: Markdown, JSON, CSV and SVG.
//!
//! | Command | md             | json            | csv                    | svg            |
//! |---------|----------------|-----------------|------------------------|----------------|
//! | `scan`  | `report.md`    | `findings.json` | `findings.csv`         | (not offered)  |
//! | `tls`   | `tls-report.md`| `tls.json`      | `tls-measurements.csv` | `readiness.svg`|
//! | `ssh`   | `ssh-report.md`| `ssh.json`      | `ssh-endpoints.csv`    | (not offered)  |
//!
//! `ssh` also writes `ssh.cdx.json` (CBOM) with `--format cbom`.

pub mod cbom;
pub mod csv;
pub mod json;
pub mod md;
pub mod sarif;
pub mod svg;

use std::path::{Path, PathBuf};

use crate::i18n::Lang;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::model::{Finding, Primitive, QuantumStatus, Severity};
use crate::ssh::Observation;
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
    /// SARIF 2.1.0 for code scanning (scan only).
    Sarif,
    /// CycloneDX cryptography bill of materials (scan, cert and ssh).
    Cbom,
}

/// CycloneDX version of the CBOM, selectable with `--cbom-spec`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum CbomSpec {
    #[default]
    #[value(name = "1.6")]
    V1_6,
    #[value(name = "1.7")]
    V1_7,
}

impl CbomSpec {
    pub fn as_str(self) -> &'static str {
        match self {
            CbomSpec::V1_6 => "1.6",
            CbomSpec::V1_7 => "1.7",
        }
    }
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Md => "md",
            Format::Json => "json",
            Format::Csv => "csv",
            Format::Svg => "svg",
            Format::Sarif => "sarif",
            Format::Cbom => "cbom",
        }
    }
}

/// File names, so documentation and tests share one source.
pub mod files {
    pub const SCAN_MD: &str = "report.md";
    pub const SCAN_JSON: &str = "findings.json";
    pub const SCAN_CSV: &str = "findings.csv";
    pub const SCAN_SARIF: &str = "findings.sarif";
    pub const SCAN_CBOM: &str = "cbom.cdx.json";
    pub const TLS_MD: &str = "tls-report.md";
    pub const TLS_JSON: &str = "tls.json";
    pub const TLS_CSV: &str = "tls-measurements.csv";
    pub const TLS_SVG: &str = "readiness.svg";
    pub const REPORT_MD: &str = "consolidated.md";
    pub const REPORT_JSON: &str = "consolidated.json";
    pub const REPORT_CBOM: &str = "consolidated.cdx.json";
    pub const SSH_MD: &str = "ssh-report.md";
    pub const SSH_JSON: &str = "ssh.json";
    pub const SSH_CSV: &str = "ssh-endpoints.csv";
    pub const SSH_CBOM: &str = "ssh.cdx.json";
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
    /// Scan root as the user gave it; for `cert`, the files given.
    pub root: &'a str,
    /// The report comes from `cert` (files given), not from a scan.
    pub cert: bool,
    /// Scan root relative to its repository root (`/` separators; empty at
    /// the repository root or outside a repository). Prefixes SARIF URIs.
    pub path_in_repository: &'a str,
    /// CycloneDX version of the CBOM.
    pub cbom_spec: CbomSpec,
    pub generated_at: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub files_ignored: usize,
    pub findings_ignored: usize,
    /// How `.gitignore` files took part in the scan.
    pub gitignore: crate::scan::Gitignore,
    /// Configuration file in effect, relative to the root.
    pub config: Option<&'a str>,
    /// Inline markers and what the active ones suppressed.
    pub suppressions: &'a [crate::scan::suppress::Suppression],
    /// Baseline in effect: the file as given, and what it did.
    pub baseline: Option<(&'a str, crate::baseline::Applied)>,
    pub duration_secs: f64,
    /// What each `--policy` profile made of the findings; empty without it.
    pub policy: &'a [crate::policy::ProfileSummary],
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

/// Everything an SSH report needs.
#[derive(Debug)]
pub struct SshReport<'a> {
    pub generated_at: String,
    /// CycloneDX version of the CBOM.
    pub cbom_spec: CbomSpec,
    pub observations: &'a [Observation],
    pub findings: &'a [Finding],
    pub duration_secs: f64,
}

/// Count findings per severity, in `Severity::ALL` order.
pub fn severity_counts(findings: &[Finding]) -> [(Severity, usize); 4] {
    Severity::ALL.map(|s| (s, findings.iter().filter(|f| f.severity == s).count()))
}

/// One algorithm the findings name, with how often and where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InventoryRow {
    pub algorithm: String,
    pub primitive: Primitive,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantum_status: Option<QuantumStatus>,
    /// Distinct parameters seen (key size, curve, parameter set), sorted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
    pub findings: usize,
    /// Distinct files (scan) or endpoints (tls).
    pub locations: usize,
}

/// Inventory order: post-quantum and hybrid assets first, then the ones to
/// migrate.
fn quantum_rank(q: Option<QuantumStatus>) -> u8 {
    match q {
        Some(QuantumStatus::Safe) => 0,
        Some(QuantumStatus::Hybrid) => 1,
        Some(QuantumStatus::Vulnerable) => 2,
        Some(QuantumStatus::Weakened) => 3,
        Some(QuantumStatus::Unknown) | None => 4,
    }
}

/// Every algorithm named by a finding, grouped by algorithm and primitive:
/// the cryptographic inventory, post-quantum and hybrid first. Findings
/// without a known algorithm (secrets, private-key files) are left out.
pub fn inventory(findings: &[Finding]) -> Vec<InventoryRow> {
    type Key = (u8, &'static str, String);
    struct Acc {
        primitive: Primitive,
        quantum: Option<QuantumStatus>,
        parameters: BTreeSet<String>,
        findings: usize,
        locations: BTreeSet<String>,
    }
    let mut groups: BTreeMap<Key, Acc> = BTreeMap::new();
    for f in findings {
        let Some(asset) = &f.asset else { continue };
        let Some(algorithm) = &asset.algorithm else {
            continue;
        };
        let key = (
            quantum_rank(f.quantum_status),
            asset.primitive.as_str(),
            algorithm.clone(),
        );
        let acc = groups.entry(key).or_insert_with(|| Acc {
            primitive: asset.primitive,
            quantum: f.quantum_status,
            parameters: BTreeSet::new(),
            findings: 0,
            locations: BTreeSet::new(),
        });
        acc.findings += 1;
        if let Some(p) = &asset.parameter {
            acc.parameters.insert(p.clone());
        }
        let location = match (&f.file, &f.host) {
            (Some(file), _) => file.clone(),
            (None, Some(host)) => format!("{host}:{}", f.port.unwrap_or(0)),
            (None, None) => String::new(),
        };
        acc.locations.insert(location);
    }
    groups
        .into_iter()
        .map(|((_, _, algorithm), a)| InventoryRow {
            algorithm,
            primitive: a.primitive,
            quantum_status: a.quantum,
            parameters: a.parameters.into_iter().collect(),
            findings: a.findings,
            locations: a.locations.len(),
        })
        .collect()
}

/// Findings per quantum status, with every status present so the keys are
/// stable. Findings without a status are not counted.
pub fn quantum_counts(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    QuantumStatus::ALL
        .into_iter()
        .map(|q| {
            let n = findings
                .iter()
                .filter(|f| f.quantum_status == Some(q))
                .count();
            (q.as_str(), n)
        })
        .collect()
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
            Format::Sarif => write(
                out,
                files::SCAN_SARIF,
                &sarif::scan(r, r.path_in_repository),
                &mut written,
            )?,
            Format::Cbom => write(out, files::SCAN_CBOM, &cbom::scan(r), &mut written)?,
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
            Format::Sarif | Format::Cbom => {}
        }
    }
    Ok(written)
}

/// Write the consolidated report in the requested formats (md, json, cbom).
/// Returns the files written.
pub fn write_report(
    m: &crate::report::Merged,
    formats: &[Format],
    out: &Path,
    lang: Lang,
    spec: CbomSpec,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(out)?;
    let mut written = Vec::new();
    for f in dedup(formats) {
        match f {
            Format::Md => write(out, files::REPORT_MD, &md::report(m, lang), &mut written)?,
            Format::Json => write(out, files::REPORT_JSON, &json::report(m), &mut written)?,
            Format::Cbom => write(
                out,
                files::REPORT_CBOM,
                &cbom::report(m, spec),
                &mut written,
            )?,
            Format::Csv | Format::Sarif | Format::Svg => {}
        }
    }
    Ok(written)
}

/// Write the SSH report in the requested formats. Returns the files written.
pub fn write_ssh(
    r: &SshReport<'_>,
    formats: &[Format],
    out: &Path,
    lang: Lang,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(out)?;
    let mut written = Vec::new();
    for f in dedup(formats) {
        match f {
            Format::Md => write(out, files::SSH_MD, &md::ssh(r, lang), &mut written)?,
            Format::Json => write(out, files::SSH_JSON, &json::ssh(r), &mut written)?,
            Format::Csv => write(
                out,
                files::SSH_CSV,
                &csv::ssh_endpoints(r.observations)?,
                &mut written,
            )?,
            Format::Cbom => write(out, files::SSH_CBOM, &cbom::ssh(r), &mut written)?,
            Format::Svg | Format::Sarif => {}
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, CryptoAsset};

    fn found(
        file: &str,
        primitive: Primitive,
        alg: &str,
        param: Option<&str>,
        q: QuantumStatus,
    ) -> Finding {
        let mut f = Finding::new(
            "r",
            Category::QuantumVulnerable,
            Severity::High,
            String::new(),
        );
        f.file = Some(file.to_string());
        f.asset = Some(CryptoAsset {
            primitive,
            algorithm: Some(alg.to_string()),
            parameter: param.map(str::to_string),
        });
        f.quantum_status = Some(q);
        f
    }

    #[test]
    fn inventory_groups_and_orders_assets() {
        use Primitive::*;
        use QuantumStatus::*;
        let mut secret = Finding::new("s", Category::Secret, Severity::High, String::new());
        secret.asset = Some(CryptoAsset {
            primitive: Credential,
            algorithm: None,
            parameter: None,
        });
        let findings = vec![
            found(
                "a.py",
                KeyEstablishment,
                "RSA",
                Some("2048-bit"),
                Vulnerable,
            ),
            found(
                "b.py",
                KeyEstablishment,
                "RSA",
                Some("1024-bit"),
                Vulnerable,
            ),
            found(
                "b.py",
                KeyEstablishment,
                "RSA",
                Some("2048-bit"),
                Vulnerable,
            ),
            found(
                "nginx.conf",
                KeyEstablishment,
                "X25519MLKEM768",
                None,
                Hybrid,
            ),
            found("k.py", KeyEstablishment, "ML-KEM", Some("ML-KEM-768"), Safe),
            found("h.py", Hash, "MD5", None, Weakened),
            secret,
        ];
        let rows = inventory(&findings);
        let names: Vec<&str> = rows.iter().map(|r| r.algorithm.as_str()).collect();
        assert_eq!(names, ["ML-KEM", "X25519MLKEM768", "RSA", "MD5"]);
        let rsa = &rows[2];
        assert_eq!((rsa.findings, rsa.locations), (3, 2));
        assert_eq!(rsa.parameters, ["1024-bit", "2048-bit"]);
        assert_eq!(rows[1].quantum_status, Some(Hybrid));
        let counts = quantum_counts(&findings);
        assert_eq!(counts["vulnerable"], 3);
        assert_eq!(counts["hybrid"], 1);
        assert_eq!(counts["safe"], 1);
        assert_eq!(counts["weakened"], 1);
        assert_eq!(counts["unknown"], 0);
    }
}
