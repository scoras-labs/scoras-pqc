// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Command-line interface definition.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use scoras_pqc::i18n::Lang;
use scoras_pqc::model::Severity;
use scoras_pqc::output::{CbomSpec, Format};
use scoras_pqc::policy::{self, Profile};

const ABOUT: &str = "Scoras PQC: cryptographic inventory and post-quantum readiness for code, configuration and TLS endpoints, by Scoras Digital.";

const LONG_ABOUT: &str = "\
Scoras PQC: cryptographic inventory and post-quantum readiness for code, configuration and TLS endpoints,
by Scoras Digital.

  scan  inventories source code and configuration for quantum-vulnerable and
        weak cryptography, hard-coded keys and secrets, and insecure TLS settings
        (read-only, offline; secrets are redacted in every output).
  tls   offers X25519MLKEM768, the hybrid key exchange that current browsers
        offer, and reports what the server negotiates, plus the certificate
        key, signature and expiry (handshake only).
  ssh   reads the key exchange, host key and cipher algorithms an SSH server
        offers (its identification string and SSH_MSG_KEXINIT name-lists,
        RFC 4253) and reports whether it offers a hybrid post-quantum key
        exchange. It authenticates nothing and starts no key exchange.
  cert  reads certificate and key files (PEM, DER, JSON Web Keys, OpenSSH)
        and reports each one's algorithm, key size or curve, signature,
        subject, issuer and validity (read-only, offline; never the content
        of a private key).
  report merges the JSON that scan, tls and cert wrote into one directory
        into a single CBOM (plus Markdown and JSON), linking each protocol to
        its certificate, key and signature algorithm (read-only, offline;
        it never scans or probes anything).

Detection is pattern-based and has false positives. Results are not a
certification or an audit.";

const AFTER_HELP: &str = "\
Exit codes: 0 success, 1 findings at or above --fail-on, 2 execution failure
(unreadable input, unwritable output, no endpoint reached), 3 invalid arguments.
Documentation: https://github.com/scoras-labs/scoras-pqc/tree/main/docs";

#[derive(Debug, Parser)]
#[command(
    name = "scoras-pqc",
    version,
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = AFTER_HELP,
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inventory a source tree for quantum-vulnerable and weak cryptography (read-only, offline).
    Scan(ScanArgs),
    /// Probe TLS endpoints for the hybrid post-quantum key exchange (handshake only).
    Tls(TlsArgs),
    /// Read the algorithms SSH servers offer, for the hybrid post-quantum key exchange (no key exchange, no authentication).
    Ssh(SshArgs),
    /// Describe certificate and key files: algorithm, size, signature, issuer, validity (read-only, offline).
    Cert(CertArgs),
    /// Merge the JSON outputs of scan, tls and cert in a directory into one CBOM (read-only, offline).
    Report(ReportArgs),
    /// Print version and build information.
    Version,
}

/// A `YYYY-MM-DD` date for `--policy-date`.
fn parse_policy_date(s: &str) -> Result<String, String> {
    if policy::valid_date(s) {
        Ok(s.to_string())
    } else {
        Err(format!("{s:?} is not a YYYY-MM-DD date"))
    }
}

/// Severity threshold for `--fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Fail on high findings.
    High,
    /// Fail on medium or high findings.
    Medium,
    /// Fail on low, medium or high findings.
    Low,
}

impl From<FailOn> for Severity {
    fn from(f: FailOn) -> Self {
        match f {
            FailOn::High => Severity::High,
            FailOn::Medium => Severity::Medium,
            FailOn::Low => Severity::Low,
        }
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Directory to scan. Never modified.
    #[arg(long, value_name = "DIR", default_value = ".")]
    pub root: PathBuf,

    /// Directory where reports are written. Skipped by the scan
    /// [default: report].
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,

    /// Comma-separated output formats: md, json, csv, sarif, cbom [default: md,json].
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    pub format: Option<Vec<Format>>,

    /// CycloneDX version of the CBOM (`--format cbom`) [default: 1.6].
    #[arg(long, value_name = "VERSION")]
    pub cbom_spec: Option<CbomSpec>,

    /// Exit with code 1 when a finding at or above this severity remains in
    /// production code.
    #[arg(long, value_name = "LEVEL")]
    pub fail_on: Option<FailOn>,

    /// Let findings in test, vendored, generated, documentation and example
    /// code count for --fail-on too.
    #[arg(long)]
    pub fail_on_all_contexts: bool,

    /// Ignore file to apply [default: <root>/.pqcignore or
    /// <root>/.scoras-pqcignore, when present].
    #[arg(long, value_name = "FILE", conflicts_with = "no_ignore")]
    pub ignore: Option<PathBuf>,

    /// Apply no ignore rules: no ignore file (.pqcignore,
    /// .scoras-pqcignore), no `exclude` entries, no inline suppressions.
    #[arg(long)]
    pub no_ignore: bool,

    /// Also scan files that .gitignore excludes.
    #[arg(long)]
    pub no_gitignore: bool,

    /// Do not read .scoras-pqc.toml.
    #[arg(long)]
    pub no_config: bool,

    /// Leave out the findings this baseline file accepts; --fail-on then
    /// counts only new findings.
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Write a baseline file that accepts every finding of this run.
    #[arg(long, value_name = "FILE")]
    pub write_baseline: Option<PathBuf>,

    /// Evaluate findings against these policy profiles: nist-ir-8547,
    /// cnsa-2.0. Adds a `policy` result to each finding that names
    /// an algorithm the profile has dates for, and a summary per profile.
    /// Only informs: it never changes --fail-on or the exit code, and is not
    /// a statement of conformance.
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    pub policy: Vec<Profile>,

    /// Evaluate --policy as of this date, `YYYY-MM-DD` [default: today].
    #[arg(long, value_name = "DATE", requires = "policy", value_parser = parse_policy_date)]
    pub policy_date: Option<String>,

    /// Report language [default: from LC_ALL / LC_MESSAGES / LANG, else en].
    #[arg(long, value_name = "LANG")]
    pub lang: Option<Lang>,

    /// Print only the summary (counts, algorithms, top priorities), not the
    /// list of findings. The reports are complete either way.
    #[arg(long, conflicts_with = "quiet")]
    pub summary: bool,

    /// Print only errors to the terminal.
    #[arg(long, short)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct TlsArgs {
    /// Hosts to probe, as HOST, HOST:PORT or [IPv6]:PORT.
    #[arg(value_name = "HOST")]
    pub targets: Vec<String>,

    /// CSV file with columns `host,category[,port]` (header row optional).
    #[arg(long, value_name = "CSV")]
    pub hosts: Option<PathBuf>,

    /// Directory where reports are written.
    #[arg(long, value_name = "DIR", default_value = "report")]
    pub out: PathBuf,

    /// Comma-separated output formats: md, json, csv, svg.
    #[arg(
        long,
        value_name = "LIST",
        value_delimiter = ',',
        default_value = "md,json,svg"
    )]
    pub format: Vec<Format>,

    /// Handshake rounds per host. A host counts as hybrid only if every successful round negotiated it.
    #[arg(long, value_name = "N", default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..=10))]
    pub rounds: u32,

    /// Hosts probed in parallel.
    #[arg(long, value_name = "N", default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..=256))]
    pub concurrency: u32,

    /// Per-handshake timeout in seconds.
    #[arg(long, value_name = "SECS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub timeout: u64,

    /// Default port when a host does not specify one.
    #[arg(long, value_name = "PORT", default_value_t = 443)]
    pub port: u16,

    /// Extra trusted root certificate(s) in PEM, for internal or test endpoints.
    #[arg(long, value_name = "PEM")]
    pub ca: Option<PathBuf>,

    /// Pause between rounds, in seconds.
    #[arg(long, value_name = "SECS", default_value_t = 5, value_parser = clap::value_parser!(u64).range(0..=300))]
    pub pause: u64,

    /// Exit with code 1 when a finding at or above this severity remains.
    #[arg(long, value_name = "LEVEL")]
    pub fail_on: Option<FailOn>,

    /// Report language [default: from LC_ALL / LC_MESSAGES / LANG, else en].
    #[arg(long, value_name = "LANG")]
    pub lang: Option<Lang>,

    /// Print only errors to the terminal.
    #[arg(long, short)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct SshArgs {
    /// Hosts to probe, as HOST, HOST:PORT or [IPv6]:PORT.
    #[arg(value_name = "HOST")]
    pub targets: Vec<String>,

    /// CSV file with columns `host,category[,port]` (header row optional).
    #[arg(long, value_name = "CSV")]
    pub hosts: Option<PathBuf>,

    /// Directory where reports are written.
    #[arg(long, value_name = "DIR", default_value = "report")]
    pub out: PathBuf,

    /// Comma-separated output formats: md, json, csv, cbom.
    #[arg(
        long,
        value_name = "LIST",
        value_delimiter = ',',
        default_value = "md,json"
    )]
    pub format: Vec<Format>,

    /// CycloneDX version of the CBOM (`--format cbom`) [default: 1.6].
    #[arg(long, value_name = "VERSION")]
    pub cbom_spec: Option<CbomSpec>,

    /// Hosts probed in parallel.
    #[arg(long, value_name = "N", default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..=256))]
    pub concurrency: u32,

    /// Per-host timeout in seconds.
    #[arg(long, value_name = "SECS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub timeout: u64,

    /// Default port when a host does not specify one.
    #[arg(long, value_name = "PORT", default_value_t = 22)]
    pub port: u16,

    /// Exit with code 1 when a finding at or above this severity is found.
    #[arg(long, value_name = "LEVEL")]
    pub fail_on: Option<FailOn>,

    /// Report language [default: from LC_ALL / LC_MESSAGES / LANG, else en].
    #[arg(long, value_name = "LANG")]
    pub lang: Option<Lang>,

    /// Print only errors to the terminal.
    #[arg(long, short)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct CertArgs {
    /// Files to read, whatever their name: certificates, certificate
    /// requests, public and private keys, JSON Web Keys, OpenSSH keys.
    /// `-` reads standard input.
    #[arg(value_name = "FILE", required = true)]
    pub files: Vec<String>,

    /// Directory where reports are written.
    #[arg(long, value_name = "DIR", default_value = "report")]
    pub out: PathBuf,

    /// Comma-separated output formats: md, json, csv, sarif, cbom.
    #[arg(
        long,
        value_name = "LIST",
        value_delimiter = ',',
        default_value = "md,json"
    )]
    pub format: Vec<Format>,

    /// CycloneDX version of the CBOM (`--format cbom`) [default: 1.6].
    #[arg(long, value_name = "VERSION")]
    pub cbom_spec: Option<CbomSpec>,

    /// Exit with code 1 when a finding at or above this severity is found.
    #[arg(long, value_name = "LEVEL")]
    pub fail_on: Option<FailOn>,

    /// Evaluate findings against these policy profiles: nist-ir-8547,
    /// cnsa-2.0. Only informs: it never changes --fail-on or the exit code,
    /// and is not a statement of conformance.
    #[arg(long, value_name = "LIST", value_delimiter = ',')]
    pub policy: Vec<Profile>,

    /// Evaluate --policy as of this date, `YYYY-MM-DD` [default: today].
    #[arg(long, value_name = "DATE", requires = "policy", value_parser = parse_policy_date)]
    pub policy_date: Option<String>,

    /// Report language [default: from LC_ALL / LC_MESSAGES / LANG, else en].
    #[arg(long, value_name = "LANG")]
    pub lang: Option<Lang>,

    /// Print only errors to the terminal.
    #[arg(long, short)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Directory with the JSON that earlier runs of `scan`, `tls` and `cert`
    /// wrote (`findings.json`, `tls.json`). Never modified.
    #[arg(long = "in", value_name = "DIR")]
    pub input: PathBuf,

    /// Directory where the consolidated reports are written.
    #[arg(long, value_name = "DIR", default_value = "report")]
    pub out: PathBuf,

    /// Comma-separated output formats: cbom, md, json.
    #[arg(
        long,
        value_name = "LIST",
        value_delimiter = ',',
        default_value = "cbom,md,json"
    )]
    pub format: Vec<Format>,

    /// CycloneDX version of the CBOM [default: 1.6].
    #[arg(long, value_name = "VERSION")]
    pub cbom_spec: Option<CbomSpec>,

    /// Report language [default: from LC_ALL / LC_MESSAGES / LANG, else en].
    #[arg(long, value_name = "LANG")]
    pub lang: Option<Lang>,

    /// Print only errors to the terminal.
    #[arg(long, short)]
    pub quiet: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn scan_defaults() {
        let cli = Cli::try_parse_from(["scoras-pqc", "scan"]).unwrap();
        let Command::Scan(a) = cli.command else {
            panic!("expected scan")
        };
        assert_eq!(a.root, PathBuf::from("."));
        // Unset so the configuration file can supply them; the scan applies
        // the defaults (md,json and report) last.
        assert!(a.format.is_none() && a.out.is_none());
        assert!(a.fail_on.is_none());
    }

    #[test]
    fn format_list_parses() {
        let cli = Cli::try_parse_from(["scoras-pqc", "scan", "--format", "md,json,csv"]).unwrap();
        let Command::Scan(a) = cli.command else {
            panic!("expected scan")
        };
        assert_eq!(a.format, Some(vec![Format::Md, Format::Json, Format::Csv]));
    }

    #[test]
    fn report_defaults() {
        let cli = Cli::try_parse_from(["scoras-pqc", "report", "--in", "d"]).unwrap();
        let Command::Report(a) = cli.command else {
            panic!("expected report")
        };
        assert_eq!(a.input, PathBuf::from("d"));
        assert_eq!(a.format, vec![Format::Cbom, Format::Md, Format::Json]);
        assert!(Cli::try_parse_from(["scoras-pqc", "report"]).is_err());
    }

    #[test]
    fn ssh_defaults() {
        let cli = Cli::try_parse_from(["scoras-pqc", "ssh", "a.example"]).unwrap();
        let Command::Ssh(a) = cli.command else {
            panic!("expected ssh")
        };
        assert_eq!((a.port, a.timeout), (22, 10));
        assert_eq!(a.format, vec![Format::Md, Format::Json]);
    }

    #[test]
    fn tls_rounds_are_bounded() {
        assert!(Cli::try_parse_from(["scoras-pqc", "tls", "--rounds", "0", "a"]).is_err());
        assert!(Cli::try_parse_from(["scoras-pqc", "tls", "--rounds", "11", "a"]).is_err());
    }
}
