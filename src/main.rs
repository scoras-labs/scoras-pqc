// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scoras-pqc` binary entry point.

mod cli;

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use cli::{Cli, Command, ScanArgs};
use scoras_pqc::scan::{self, ScanOptions};
use scoras_pqc::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            print_version();
            ExitCode::SUCCESS
        }
        Command::Scan(args) => run_scan(&args),
        Command::Tls(_) => {
            eprintln!("scoras-pqc: this subcommand is not available in this build yet");
            ExitCode::from(2)
        }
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
