// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scoras-pqc` binary entry point.

mod cli;

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use cli::{Cli, Command, ScanArgs, TlsArgs};
use scoras_pqc::scan::{self, ScanOptions};
use scoras_pqc::tls::{self, probe, targets};
use scoras_pqc::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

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

fn run_scan(args: &ScanArgs) -> ExitCode {
    let opts = ScanOptions {
        skip_rel: out_dir_inside_root(&args.root, &args.out)
            .into_iter()
            .collect(),
        ..ScanOptions::default()
    };
    let result = match scan::scan(&args.root, &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scoras-pqc: {e}");
            return ExitCode::from(2);
        }
    };
    for f in &result.findings {
        println!(
            "{:<6}  {:<22}  {:<26}  {}  {}",
            f.severity.as_str(),
            f.category.as_str(),
            f.rule,
            f.location(),
            f.evidence
        );
    }
    println!(
        "{} files scanned, {} skipped, {} findings in {:.2}s",
        result.files_scanned,
        result.files_skipped,
        result.findings.len(),
        result.duration.as_secs_f64()
    );
    ExitCode::SUCCESS
}

fn run_tls(args: &TlsArgs) -> ExitCode {
    let mut list = Vec::new();
    for t in &args.targets {
        match targets::parse_target(t, args.port, "") {
            Ok(t) => list.push(t),
            Err(e) => {
                eprintln!("scoras-pqc: {e}");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(csv) = &args.hosts {
        match targets::load_csv(csv, args.port) {
            Ok((ts, warnings)) => {
                for w in warnings {
                    eprintln!("scoras-pqc: {}: {w}", csv.display());
                }
                list.extend(ts);
            }
            Err(e) => {
                eprintln!("scoras-pqc: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let list = targets::dedupe(list);
    if list.is_empty() {
        eprintln!("scoras-pqc: no target given (pass HOST arguments or --hosts FILE)");
        return ExitCode::from(2);
    }
    let cfg = match probe::client_config(args.ca.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("scoras-pqc: {e}");
            return ExitCode::from(2);
        }
    };
    let opts = probe::ProbeOptions {
        rounds: args.rounds,
        concurrency: args.concurrency as usize,
        timeout: std::time::Duration::from_secs(args.timeout),
        pause: std::time::Duration::from_secs(args.pause),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("scoras-pqc: cannot start the async runtime: {e}");
            return ExitCode::from(2);
        }
    };
    let quiet = args.quiet;
    let started = std::time::Instant::now();
    let measurements = runtime.block_on(probe::probe_all(&list, &opts, cfg, &|m| {
        if !quiet {
            let what = match &m.error {
                Some(e) => format!("error: {e}"),
                None => format!("{} {} {}ms", m.tls_version, m.key_exchange, m.latency_ms),
            };
            eprintln!("  round {}  {}:{}  {what}", m.round, m.host, m.port);
        }
    }));
    let summaries = tls::summarize(&measurements);
    let findings = tls::findings(&summaries);
    for f in &findings {
        println!(
            "{:<6}  {:<22}  {:<26}  {}  {}",
            f.severity.as_str(),
            f.category.as_str(),
            f.rule,
            f.location(),
            f.evidence
        );
    }
    let hybrid = summaries.iter().filter(|s| s.hybrid).count();
    let reachable = summaries.iter().filter(|s| s.reachable()).count();
    println!(
        "{} endpoints, {} reachable, {} hybrid post-quantum, {} round{} in {:.2}s",
        summaries.len(),
        reachable,
        hybrid,
        args.rounds,
        if args.rounds == 1 { "" } else { "s" },
        started.elapsed().as_secs_f64()
    );
    ExitCode::SUCCESS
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
    println!("TLS backend: rustls + aws-lc-rs (offers X25519MLKEM768 first)");
    println!(
        "Target: {}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    println!("License: Apache-2.0 | {REPO_URL}");
    println!("Pattern-based detection; not a certification or audit.");
}
