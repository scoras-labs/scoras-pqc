// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scoras-pqc` binary entry point.

#![forbid(unsafe_code)]

mod cli;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;
use cli::{Cli, Command, FailOn, ScanArgs, TlsArgs};
use scoras_pqc::i18n::{Lang, Messages, fill, messages};
use scoras_pqc::ignore::{self, IgnoreSet};
use scoras_pqc::model::{Finding, Severity};
use scoras_pqc::output::{self, Format, ScanReport, TlsReport};
use scoras_pqc::scan::{self, ScanOptions};
use scoras_pqc::tls::{self, probe, targets};
use scoras_pqc::{REPO_URL, TOOL_NAME, VENDOR, VERSION, clock};

/// Findings printed to the terminal; the reports carry all of them.
const CONSOLE_MAX_FINDINGS: usize = 20;

const EXIT_FINDINGS: u8 = 1;
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            print_version();
            ExitCode::SUCCESS
        }
        Command::Scan(args) => run_scan(&args),
        Command::Tls(args) => run_tls(&args),
    }
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("scoras-pqc: {msg}");
    ExitCode::from(EXIT_USAGE)
}

fn run_scan(args: &ScanArgs) -> ExitCode {
    if args.format.contains(&Format::Svg) {
        return fail("the svg format is available only for `tls`; use md, json or csv");
    }
    let lang = Lang::resolve(args.lang);
    let m = messages(lang);

    let ignore = match load_ignore(args) {
        Ok(i) => i,
        Err(e) => return fail(e),
    };
    if let Some((path, set)) = &ignore
        && !args.quiet
    {
        for w in &set.warnings {
            eprintln!("scoras-pqc: {}: {w}", path.display());
        }
    }
    let set = ignore.as_ref().map(|(_, s)| s);
    let keep = |rel: &str| set.is_none_or(|s| !s.ignores_path(rel));
    let opts = ScanOptions {
        skip_rel: out_dir_inside_root(&args.root, &args.out)
            .into_iter()
            .collect(),
        keep_path: &keep,
        ..ScanOptions::default()
    };
    let mut result = match scan::scan(&args.root, &opts) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let suppressed = set.map_or(0, |s| s.filter(&mut result.findings));

    let root = args.root.display().to_string();
    let report = ScanReport {
        root: &root,
        generated_at: clock::now_rfc3339(),
        files_scanned: result.files_scanned,
        files_skipped: result.files_skipped,
        files_ignored: result.files_ignored,
        findings_ignored: suppressed,
        duration_secs: result.duration.as_secs_f64(),
        findings: &result.findings,
    };
    let written = match output::write_scan(&report, &args.format, &args.out, lang) {
        Ok(w) => w,
        Err(e) => {
            return fail(format!(
                "cannot write reports to {}: {e}",
                args.out.display()
            ));
        }
    };
    if !args.quiet {
        println!("{TOOL_NAME} {VERSION} · scan {root}");
        print_findings(&result.findings, m);
        println!(
            "{}",
            fill(
                m.console_scan,
                &[
                    ("scanned", &result.files_scanned),
                    ("skipped", &result.files_skipped),
                    ("ignored", &result.files_ignored),
                    ("findings", &result.findings.len()),
                    ("suppressed", &suppressed),
                    ("secs", &format!("{:.2}", result.duration.as_secs_f64())),
                ]
            )
        );
        print_written(&written, m);
    }
    exit_for(&result.findings, args.fail_on, m)
}

/// The ignore file in effect: `--ignore FILE`, else `<root>/.pqcignore` when
/// present, unless `--no-ignore`.
fn load_ignore(args: &ScanArgs) -> Result<Option<(PathBuf, IgnoreSet)>, String> {
    if args.no_ignore {
        return Ok(None);
    }
    let (path, explicit) = match &args.ignore {
        Some(p) => (p.clone(), true),
        None => (args.root.join(ignore::FILE_NAME), false),
    };
    if !explicit && !path.is_file() {
        return Ok(None);
    }
    IgnoreSet::load(&path)
        .map(|s| Some((path.clone(), s)))
        .map_err(|e| format!("cannot read ignore file {}: {e}", path.display()))
}

fn run_tls(args: &TlsArgs) -> ExitCode {
    let lang = Lang::resolve(args.lang);
    let m = messages(lang);
    let mut list = Vec::new();
    for t in &args.targets {
        match targets::parse_target(t, args.port, "") {
            Ok(t) => list.push(t),
            Err(e) => return fail(e),
        }
    }
    if let Some(csv) = &args.hosts {
        match targets::load_csv(csv, args.port) {
            Ok((ts, warnings)) => {
                if !args.quiet {
                    for w in warnings {
                        eprintln!("scoras-pqc: {}: {w}", csv.display());
                    }
                }
                list.extend(ts);
            }
            Err(e) => return fail(e),
        }
    }
    let list = targets::dedupe(list);
    if list.is_empty() {
        return fail("no target given (pass HOST arguments or --hosts FILE)");
    }
    let cfg = match probe::client_config(args.ca.as_deref()) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let opts = probe::ProbeOptions {
        rounds: args.rounds,
        concurrency: args.concurrency as usize,
        timeout: Duration::from_secs(args.timeout),
        pause: Duration::from_secs(args.pause),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail(format!("cannot start the async runtime: {e}")),
    };
    let quiet = args.quiet;
    if !quiet {
        println!(
            "{TOOL_NAME} {VERSION} · tls · {}",
            fill(
                m.console_tls_start,
                &[("n", &list.len()), ("r", &args.rounds)]
            )
        );
    }
    let started = Instant::now();
    let measurements = runtime.block_on(probe::probe_all(&list, &opts, cfg, &|x| {
        if !quiet {
            let what = match &x.error {
                Some(e) => format!("error: {e}"),
                None => format!("{} {} {} ms", x.tls_version, x.key_exchange, x.latency_ms),
            };
            eprintln!("  [{}] {}:{}  {what}", x.round, x.host, x.port);
        }
    }));
    let elapsed = started.elapsed().as_secs_f64();
    let summaries = tls::summarize(&measurements);
    let findings = tls::findings(&summaries);
    let report = TlsReport {
        generated_at: clock::now_rfc3339(),
        rounds: args.rounds,
        offered_groups: probe::OFFERED_GROUPS,
        summaries: &summaries,
        categories: tls::category_rows(&summaries),
        measurements: &measurements,
        findings: &findings,
        duration_secs: elapsed,
    };
    let written = match output::write_tls(&report, &args.format, &args.out, lang) {
        Ok(w) => w,
        Err(e) => {
            return fail(format!(
                "cannot write reports to {}: {e}",
                args.out.display()
            ));
        }
    };
    if !quiet {
        print_findings(&findings, m);
        println!(
            "{}",
            fill(
                m.console_tls,
                &[
                    ("endpoints", &summaries.len()),
                    (
                        "reachable",
                        &summaries.iter().filter(|s| s.reachable()).count()
                    ),
                    ("hybrid", &summaries.iter().filter(|s| s.hybrid).count()),
                    ("secs", &format!("{elapsed:.2}")),
                ]
            )
        );
        print_written(&written, m);
    }
    exit_for(&findings, args.fail_on, m)
}

fn print_findings(findings: &[Finding], m: &Messages) {
    for f in findings.iter().take(CONSOLE_MAX_FINDINGS) {
        println!(
            "  {:<6}  {:<26}  {}  {}",
            f.severity.as_str(),
            f.rule,
            f.location(),
            f.evidence
        );
    }
    if findings.len() > CONSOLE_MAX_FINDINGS {
        println!(
            "  {}",
            fill(
                m.console_more,
                &[("n", &(findings.len() - CONSOLE_MAX_FINDINGS))]
            )
        );
    }
}

fn print_written(written: &[PathBuf], m: &Messages) {
    if written.is_empty() {
        return;
    }
    println!("{}", m.console_written);
    for p in written {
        println!("  {}", p.display());
    }
    println!("{}", m.disclaimer_short);
}

/// Exit 1 when any finding meets the `--fail-on` threshold. Info never fails.
fn exit_for(findings: &[Finding], fail_on: Option<FailOn>, m: &Messages) -> ExitCode {
    let Some(level) = fail_on else {
        return ExitCode::SUCCESS;
    };
    let threshold = Severity::from(level);
    let n = findings
        .iter()
        .filter(|f| f.severity.meets(threshold))
        .count();
    if n == 0 {
        return ExitCode::SUCCESS;
    }
    eprintln!(
        "scoras-pqc: {}",
        fill(m.console_fail, &[("n", &n), ("level", &threshold.as_str())])
    );
    ExitCode::from(EXIT_FINDINGS)
}

/// When the output directory lies inside the scan root, return its path
/// relative to the root so the walk skips it.
fn out_dir_inside_root(root: &Path, out: &Path) -> Option<String> {
    let root = std::fs::canonicalize(root).ok()?;
    let out = std::fs::canonicalize(out).ok()?;
    let rel = out.strip_prefix(&root).ok()?;
    let rel = scan::walk::relative(Path::new(""), rel);
    (!rel.is_empty()).then_some(rel)
}

fn print_version() {
    println!("{TOOL_NAME} {VERSION}");
    println!("Post-quantum readiness scanner for code and TLS endpoints, by {VENDOR}.");
    println!(
        "TLS backend: rustls + aws-lc-rs (offers {} in this order)",
        probe::OFFERED_GROUPS.join(", ")
    );
    println!(
        "Target: {}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!("License: Apache-2.0 | {REPO_URL}");
    println!("{}", output::DISCLAIMER);
}
