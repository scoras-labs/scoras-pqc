// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scoras-pqc` binary entry point.

mod cli;

use std::process::ExitCode;

use clap::Parser;
use cli::{Cli, Command};
use scoras_pqc::{REPO_URL, TOOL_NAME, VENDOR, VERSION};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Version => {
            print_version();
            ExitCode::SUCCESS
        }
        Command::Scan(_) | Command::Tls(_) => {
            eprintln!("scoras-pqc: this subcommand is not available in this build yet");
            ExitCode::from(2)
        }
    }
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
