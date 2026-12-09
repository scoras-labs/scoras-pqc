// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `scoras-pqc` binary entry point.

#![forbid(unsafe_code)]

mod cli;
mod config;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;
use cli::{CertArgs, Cli, Command, FailOn, ReportArgs, ScanArgs, SshArgs, TlsArgs};
use scoras_pqc::baseline::Baseline;
use scoras_pqc::i18n::{Lang, Messages, fill, messages};
use scoras_pqc::ignore::{self, IgnoreSet};
use scoras_pqc::keys::Form;
use scoras_pqc::model::{Context, Finding, Severity};
use scoras_pqc::output::{self, Format, ScanReport, SshReport, TlsReport};
use scoras_pqc::policy;
use scoras_pqc::scan::suppress::SuppressionStatus;
use scoras_pqc::scan::{self, ScanOptions};
use scoras_pqc::ssh;
use scoras_pqc::tls::{self, probe, targets};
use scoras_pqc::{REPO_URL, TOOL_NAME, VENDOR, VERSION, catalog, cert, clock};

/// Console output that never panics. `println!` panics when stdout is a
/// closed pipe (`scoras-pqc scan ... | head`); a closed console is not an
/// error here: the reports are written to files and the exit code is
/// unchanged, so write errors on the console are ignored.
macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout().lock(), $($arg)*);
    }};
}

/// Like `out!`, for stderr.
macro_rules! err {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

/// Findings printed to the terminal; the reports carry all of them.
const CONSOLE_MAX_FINDINGS: usize = 20;

/// Exit codes (see docs/USAGE.md): `0` no violation, `1` policy violated
/// (`--fail-on`), `2` execution failure (unreadable or unparsable input,
/// unwritable output, no TLS endpoint reachable), `3` invalid arguments.
/// An execution failure takes precedence over a policy violation.
const EXIT_FINDINGS: u8 = 1;
const EXIT_FAILURE: u8 = 2;
const EXIT_USAGE: u8 = 3;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and --version print to stdout and succeed; any other
            // parse error is an invalid argument.
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::from(EXIT_USAGE)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match cli.command {
        Command::Version => {
            print_version();
            ExitCode::SUCCESS
        }
        Command::Scan(args) => run_scan(&args),
        Command::Tls(args) => run_tls(&args),
        Command::Ssh(args) => run_ssh(&args),
        Command::Cert(args) => run_cert(&args),
        Command::Report(args) => run_report(&args),
    }
}

/// Invalid arguments: exit 3.
fn usage(msg: impl std::fmt::Display) -> ExitCode {
    err!("scoras-pqc: {msg}");
    ExitCode::from(EXIT_USAGE)
}

/// Execution failure (read, parse, write, runtime): exit 2.
fn fail(msg: impl std::fmt::Display) -> ExitCode {
    err!("scoras-pqc: {msg}");
    ExitCode::from(EXIT_FAILURE)
}

fn run_scan(args: &ScanArgs) -> ExitCode {
    // Configuration: arguments first, then .scoras-pqc.toml, then defaults.
    let config = if args.no_config {
        None
    } else {
        match config::discover(&args.root) {
            Ok(c) => c,
            Err(e) => return fail(e),
        }
    };
    let cfg = config.as_ref();
    let format = args
        .format
        .clone()
        .or_else(|| cfg.and_then(|c| c.format.clone()))
        .unwrap_or_else(|| vec![Format::Md, Format::Json]);
    if format.contains(&Format::Svg) {
        return usage("the svg format is available only for `tls`; use md, json or csv");
    }
    let out_dir = args
        .out
        .clone()
        .or_else(|| cfg.and_then(|c| c.out.clone()))
        .unwrap_or_else(|| PathBuf::from("report"));
    let fail_on = args.fail_on.or(cfg.and_then(|c| c.fail_on));
    let all_contexts =
        args.fail_on_all_contexts || cfg.and_then(|c| c.fail_on_all_contexts).unwrap_or(false);
    if all_contexts && fail_on.is_none() {
        return usage(
            "--fail-on-all-contexts needs --fail-on (or fail_on in the configuration file)",
        );
    }
    let gitignore = !args.no_gitignore && cfg.and_then(|c| c.gitignore).unwrap_or(true);
    let lang = Lang::resolve(args.lang.or(cfg.and_then(|c| c.lang)));
    let m = messages(lang);

    // Ignore rules: the ignore file, plus `exclude` entries from the
    // configuration; `--no-ignore` drops both.
    let mut ignores: Vec<(PathBuf, IgnoreSet)> = Vec::new();
    if !args.no_ignore {
        let explicit = args
            .ignore
            .clone()
            .or_else(|| cfg.and_then(|c| c.ignore_file.clone()));
        match load_ignore(&args.root, explicit) {
            Ok(Some(i)) => ignores.push(i),
            Ok(None) => {}
            Err(e) => return fail(e),
        }
        if let Some(c) = cfg
            && !c.exclude.is_empty()
        {
            let mut set = IgnoreSet::parse(&c.exclude.join("\n"));
            for w in &mut set.warnings {
                *w = w.replacen("line ", "exclude entry ", 1);
            }
            ignores.push((c.path.clone(), set));
        }
    }
    if !args.quiet {
        for (path, set) in &ignores {
            for w in &set.warnings {
                err!("scoras-pqc: {}: {w}", path.display());
            }
        }
    }
    let keep = |rel: &str| !ignores.iter().any(|(_, s)| s.ignores_path(rel));
    let context_rules: Vec<(regex::Regex, Context)> = cfg
        .map(|c| {
            c.contexts
                .iter()
                .flat_map(|(ctx, globs)| globs.iter().map(|g| (ignore::glob_regex(g), *ctx)))
                .collect()
        })
        .unwrap_or_default();
    let context_for = |rel: &str| {
        context_rules
            .iter()
            .find(|(re, _)| re.is_match(rel))
            .map(|(_, ctx)| *ctx)
    };
    let opts = ScanOptions {
        skip_rel: out_dir_inside_root(&args.root, &out_dir)
            .into_iter()
            .collect(),
        keep_path: &keep,
        gitignore,
        context_for: &context_for,
        suppressions: !args.no_ignore,
        ..ScanOptions::default()
    };
    let mut result = match scan::scan(&args.root, &opts) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let suppressed: usize = ignores
        .iter()
        .map(|(_, s)| s.filter(&mut result.findings))
        .sum();
    let in_code: usize = result.suppressions.iter().map(|s| s.findings.len()).sum();

    // Baselines: write one from this run's findings (before any baseline is
    // applied), then leave out the findings the given baseline accepts.
    let generated_at = clock::now_rfc3339();
    let mut written_extra = Vec::new();
    if let Some(path) = &args.write_baseline {
        let b = Baseline::from_findings(&result.findings, &generated_at);
        if let Err(e) = std::fs::write(path, b.to_json()) {
            return fail(format!("cannot write baseline {}: {e}", path.display()));
        }
        written_extra.push(path.clone());
    }
    let baseline_source: Option<(PathBuf, String)> = match &args.baseline {
        Some(p) => Some((p.clone(), p.display().to_string())),
        None => cfg.and_then(|c| c.baseline.clone()),
    };
    let mut applied = None;
    if let Some((path, shown)) = &baseline_source {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return fail(format!("cannot read baseline {}: {e}", path.display())),
        };
        let b = match Baseline::parse(&text) {
            Ok(b) => b,
            Err(e) => return fail(format!("{}: {e}", path.display())),
        };
        applied = Some((shown.as_str(), b.apply(&mut result.findings)));
    }
    if !args.quiet {
        for s in &result.suppressions {
            let at = format!("{}:{}", s.file, s.line);
            match s.status {
                SuppressionStatus::Rejected => err!(
                    "scoras-pqc: {at}: suppression rejected, findings kept: {}",
                    s.problem.as_deref().unwrap_or("invalid")
                ),
                SuppressionStatus::Expired => err!(
                    "scoras-pqc: {at}: suppression expired after {}; its findings are reported again",
                    s.until.as_deref().unwrap_or("?")
                ),
                SuppressionStatus::Active => {}
            }
        }
    }

    let policy_summary = policy::apply(
        &mut result.findings,
        &args.policy,
        &args.policy_date.clone().unwrap_or_else(policy::today),
    );
    let root = args.root.display().to_string();
    let path_in_repository = scoras_pqc::scan::walk::path_in_repository(&args.root);
    let report = ScanReport {
        root: &root,
        cert: false,
        path_in_repository: &path_in_repository,
        cbom_spec: args
            .cbom_spec
            .or(cfg.and_then(|c| c.cbom_spec))
            .unwrap_or_default(),
        generated_at,
        files_scanned: result.files_scanned,
        files_skipped: result.files_skipped,
        files_ignored: result.files_ignored,
        findings_ignored: suppressed,
        gitignore: result.gitignore,
        config: cfg.map(|c| c.shown.as_str()),
        suppressions: &result.suppressions,
        baseline: applied,
        duration_secs: result.duration.as_secs_f64(),
        policy: &policy_summary,
        findings: &result.findings,
    };
    let written = match output::write_scan(&report, &format, &out_dir, lang) {
        Ok(mut w) => {
            w.extend(written_extra);
            w
        }
        Err(e) => {
            return fail(format!(
                "cannot write reports to {}: {e}",
                out_dir.display()
            ));
        }
    };
    if !args.quiet {
        out!("{TOOL_NAME} {VERSION} · scan {root}");
        print_scan_summary(&result.findings, m);
        if !args.summary && !result.findings.is_empty() {
            out!("{}", m.findings_heading);
            print_findings(&result.findings, m);
        }
        out!(
            "{}",
            fill(
                m.console_scan,
                &[
                    ("scanned", &result.files_scanned),
                    ("skipped", &result.files_skipped),
                    ("ignored", &result.files_ignored),
                    ("findings", &result.findings.len()),
                    ("suppressed", &(suppressed + in_code)),
                    ("secs", &format!("{:.2}", result.duration.as_secs_f64())),
                ]
            )
        );
        if let Some((file, a)) = applied {
            out!(
                "{}",
                fill(
                    m.baseline_value,
                    &[
                        ("file", &file),
                        ("known", &a.known),
                        ("missing", &a.not_reported)
                    ]
                )
            );
        }
        print_written(&written, m);
    }
    exit_for(&result.findings, fail_on, all_contexts, m)
}

/// The ignore file in effect: `explicit` (`--ignore FILE` or `ignore_file`
/// in the configuration), else `<root>/.pqcignore` or
/// `<root>/.scoras-pqcignore` when present (not both).
fn load_ignore(
    root: &Path,
    explicit: Option<PathBuf>,
) -> Result<Option<(PathBuf, IgnoreSet)>, String> {
    let path = match explicit {
        Some(p) => p,
        None => {
            let found: Vec<PathBuf> = ignore::FILE_NAMES
                .iter()
                .map(|n| root.join(n))
                .filter(|p| p.is_file())
                .collect();
            match found.as_slice() {
                [] => return Ok(None),
                [one] => one.clone(),
                _ => {
                    return Err(format!(
                        "both {} and {} are in {}; keep one",
                        ignore::FILE_NAMES[0],
                        ignore::FILE_NAMES[1],
                        root.display()
                    ));
                }
            }
        }
    };
    IgnoreSet::load(&path)
        .map(|s| Some((path.clone(), s)))
        .map_err(|e| format!("cannot read ignore file {}: {e}", path.display()))
}

fn run_tls(args: &TlsArgs) -> ExitCode {
    if let Some(f) = args
        .format
        .iter()
        .find(|f| matches!(f, Format::Sarif | Format::Cbom))
    {
        return usage(format!(
            "the {} format is available only for `scan`; use md, json, csv or svg",
            f.as_str()
        ));
    }
    let lang = Lang::resolve(args.lang);
    let m = messages(lang);
    let mut list = Vec::new();
    for t in &args.targets {
        match targets::parse_target(t, args.port, "") {
            Ok(t) => list.push(t),
            Err(e) => return usage(e),
        }
    }
    if let Some(csv) = &args.hosts {
        match targets::load_csv(csv, args.port) {
            Ok((ts, warnings)) => {
                if !args.quiet {
                    for w in warnings {
                        err!("scoras-pqc: {}: {w}", csv.display());
                    }
                }
                list.extend(ts);
            }
            Err(e) => return fail(e),
        }
    }
    let list = targets::dedupe(list);
    if list.is_empty() {
        return usage("no target given (pass HOST arguments or --hosts FILE)");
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
        out!(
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
            err!("  [{}] {}:{}  {what}", x.round, x.host, x.port);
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
        out!(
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
    // Every endpoint failed: the run measured nothing, which is an execution
    // failure (exit 2) and takes precedence over --fail-on.
    if summaries.iter().all(|s| !s.reachable()) {
        err!(
            "scoras-pqc: {}",
            fill(m.console_tls_all_failed, &[("n", &summaries.len())])
        );
        return ExitCode::from(EXIT_FAILURE);
    }
    exit_for(&findings, args.fail_on, true, m)
}

fn run_ssh(args: &SshArgs) -> ExitCode {
    if let Some(f) = args
        .format
        .iter()
        .find(|f| matches!(f, Format::Sarif | Format::Svg))
    {
        return usage(format!(
            "the {} format is not available for `ssh`; use md, json, csv or cbom",
            f.as_str()
        ));
    }
    let lang = Lang::resolve(args.lang);
    let m = messages(lang);
    let mut list = Vec::new();
    for t in &args.targets {
        match targets::parse_target(t, args.port, "") {
            Ok(t) => list.push(t),
            Err(e) => return usage(e),
        }
    }
    if let Some(csv) = &args.hosts {
        match targets::load_csv(csv, args.port) {
            Ok((ts, warnings)) => {
                if !args.quiet {
                    for w in warnings {
                        err!("scoras-pqc: {}: {w}", csv.display());
                    }
                }
                list.extend(ts);
            }
            Err(e) => return fail(e),
        }
    }
    let list = targets::dedupe(list);
    if list.is_empty() {
        return usage("no target given (pass HOST arguments or --hosts FILE)");
    }
    let opts = ssh::probe::ProbeOptions {
        concurrency: args.concurrency as usize,
        timeout: Duration::from_secs(args.timeout),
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
        out!(
            "{TOOL_NAME} {VERSION} · ssh · {}",
            fill(m.console_ssh_start, &[("n", &list.len())])
        );
    }
    let started = Instant::now();
    let observations = runtime.block_on(ssh::probe::probe_all(&list, &opts, &|x| {
        if !quiet {
            let what = match &x.error {
                Some(e) => format!("error: {e}"),
                None => format!("{} {} ms", x.preferred_kex, x.latency_ms),
            };
            err!("  {}:{}  {what}", x.host, x.port);
        }
    }));
    let elapsed = started.elapsed().as_secs_f64();
    let findings = ssh::findings(&observations);
    let report = SshReport {
        generated_at: clock::now_rfc3339(),
        cbom_spec: args.cbom_spec.unwrap_or_default(),
        observations: &observations,
        findings: &findings,
        duration_secs: elapsed,
    };
    let written = match output::write_ssh(&report, &args.format, &args.out, lang) {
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
        out!(
            "{}",
            fill(
                m.console_ssh,
                &[
                    ("endpoints", &observations.len()),
                    (
                        "reachable",
                        &observations.iter().filter(|s| s.reachable()).count()
                    ),
                    ("hybrid", &observations.iter().filter(|s| s.hybrid).count()),
                    ("secs", &format!("{elapsed:.2}")),
                ]
            )
        );
        print_written(&written, m);
    }
    // Every endpoint failed: the run measured nothing, which is an execution
    // failure (exit 2) and takes precedence over --fail-on.
    if observations.iter().all(|s| !s.reachable()) {
        err!(
            "scoras-pqc: {}",
            fill(m.console_ssh_all_failed, &[("n", &observations.len())])
        );
        return ExitCode::from(EXIT_FAILURE);
    }
    exit_for(&findings, args.fail_on, true, m)
}

/// Summary first: counts by severity and context, the algorithms found by
/// quantum status, and the top five priorities in production code.
fn print_scan_summary(findings: &[Finding], m: &Messages) {
    use scoras_pqc::model::QuantumStatus as Q;
    out!("{}", m.summary);
    if findings.is_empty() {
        out!("  {}", m.no_findings);
        return;
    }
    let [high, medium, low, info] = output::severity_counts(findings).map(|(_, n)| n);
    out!(
        "  {}",
        fill(
            m.console_findings,
            &[
                ("n", &findings.len()),
                ("high", &high),
                ("medium", &medium),
                ("low", &low),
                ("info", &info),
            ]
        )
    );
    let outside = findings.iter().filter(|f| !f.in_production()).count();
    if outside > 0 {
        out!(
            "  {}",
            fill(
                m.console_production,
                &[
                    ("inside", &(findings.len() - outside)),
                    ("outside", &outside)
                ]
            )
        );
    }
    let inventory = output::inventory(findings);
    if !inventory.is_empty() {
        let count = |q: Q| {
            inventory
                .iter()
                .filter(|r| r.quantum_status == Some(q))
                .count()
        };
        let known = [Q::Vulnerable, Q::Weakened, Q::Hybrid, Q::Safe].map(count);
        let other = inventory.len() - known.iter().sum::<usize>();
        out!(
            "  {}",
            fill(
                m.console_assets,
                &[
                    ("n", &inventory.len()),
                    ("vulnerable", &known[0]),
                    ("weakened", &known[1]),
                    ("hybrid", &known[2]),
                    ("safe", &known[3]),
                    ("other", &other),
                ]
            )
        );
    }
    let top: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.in_production() && f.severity != Severity::Info)
        .take(5)
        .collect();
    if !top.is_empty() {
        out!("{}", m.console_top);
        for (k, f) in top.iter().enumerate() {
            out!(
                "  {}. {:<6}  {:<26}  {}",
                k + 1,
                f.severity.as_str(),
                f.rule,
                f.location()
            );
        }
    }
}

fn print_findings(findings: &[Finding], m: &Messages) {
    for f in findings.iter().take(CONSOLE_MAX_FINDINGS) {
        out!(
            "  {:<6}  {:<26}  {}  {}",
            f.severity.as_str(),
            f.rule,
            f.location(),
            f.evidence
        );
    }
    if findings.len() > CONSOLE_MAX_FINDINGS {
        out!(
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
    out!("{}", m.console_written);
    for p in written {
        out!("  {}", p.display());
    }
    out!("{}", m.disclaimer_short);
}

/// Exit 1 when any finding meets the `--fail-on` threshold. Info never fails.
/// Only production code counts unless `all_contexts` is set; findings left
/// out that way are reported on stderr so a green run is not misleading.
fn exit_for(
    findings: &[Finding],
    fail_on: Option<FailOn>,
    all_contexts: bool,
    m: &Messages,
) -> ExitCode {
    let Some(level) = fail_on else {
        return ExitCode::SUCCESS;
    };
    let threshold = Severity::from(level);
    let (gated, outside): (Vec<&Finding>, Vec<&Finding>) = findings
        .iter()
        .filter(|f| f.severity.meets(threshold))
        .partition(|f| all_contexts || f.in_production());
    if !outside.is_empty() {
        err!(
            "scoras-pqc: {}",
            fill(
                m.console_not_gated,
                &[("n", &outside.len()), ("level", &threshold.as_str())]
            )
        );
    }
    let n = gated.len();
    if n == 0 {
        return ExitCode::SUCCESS;
    }
    err!(
        "scoras-pqc: {}",
        fill(m.console_fail, &[("n", &n), ("level", &threshold.as_str())])
    );
    ExitCode::from(EXIT_FINDINGS)
}

fn run_cert(args: &CertArgs) -> ExitCode {
    if args.format.contains(&Format::Svg) {
        return usage(
            "the svg format is available only for `tls`; use md, json, csv, sarif or cbom",
        );
    }
    if args.files.iter().filter(|f| *f == cert::STDIN_ARG).count() > 1 {
        return usage("standard input (-) can be read only once");
    }
    if let Some(dir) = args
        .files
        .iter()
        .find(|f| *f != cert::STDIN_ARG && Path::new(f).is_dir())
    {
        return usage(format!(
            "{dir} is a directory; `cert` reads files (`scan --root {dir}` reads a tree)"
        ));
    }
    let lang = Lang::resolve(args.lang);
    let m = messages(lang);
    let mut result = match cert::inspect(&args.files, &mut std::io::stdin().lock()) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    if result.items.is_empty() {
        return fail(format!(
            "{}: {}",
            result.empty.join(", "),
            m.certcmd_nothing
        ));
    }
    if !args.quiet {
        for file in &result.empty {
            err!("scoras-pqc: {file}: {}", m.certcmd_nothing);
        }
    }

    let policy_summary = policy::apply(
        &mut result.findings,
        &args.policy,
        &args.policy_date.clone().unwrap_or_else(policy::today),
    );

    // Report paths are the files as given; SARIF prefixes them with the
    // current directory's place in its repository when they are relative.
    let names: Vec<String> = args.files.iter().map(|f| cert::shown_name(f)).collect();
    let mut root = names
        .iter()
        .take(10)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > 10 {
        root.push_str(", ...");
    }
    let relative = args.files.iter().all(|f| {
        let p = Path::new(f);
        f == cert::STDIN_ARG
            || (p.is_relative() && !p.components().any(|c| c == std::path::Component::ParentDir))
    });
    let path_in_repository = if relative {
        scan::walk::path_in_repository(Path::new("."))
    } else {
        String::new()
    };
    let report = ScanReport {
        root: &root,
        cert: true,
        path_in_repository: &path_in_repository,
        cbom_spec: args.cbom_spec.unwrap_or_default(),
        generated_at: clock::now_rfc3339(),
        files_scanned: result.files_read,
        files_skipped: 0,
        files_ignored: 0,
        findings_ignored: 0,
        gitignore: scan::Gitignore::Disabled,
        config: None,
        suppressions: &[],
        baseline: None,
        duration_secs: result.duration.as_secs_f64(),
        policy: &policy_summary,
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
        out!("{TOOL_NAME} {VERSION} · cert");
        let now = clock::unix_now();
        for item in &result.items {
            print_item(item, m, lang, now);
        }
        out!(
            "{}",
            fill(
                m.console_cert,
                &[
                    ("files", &result.files_read),
                    ("items", &result.items.len()),
                    ("findings", &result.findings.len()),
                    ("secs", &format!("{:.2}", result.duration.as_secs_f64())),
                ]
            )
        );
        print_written(&written, m);
    }
    // The files were named one by one: every finding counts, whatever the
    // context of its path.
    exit_for(&result.findings, args.fail_on, true, m)
}

/// `report`: merge the JSON files of earlier runs. Reads only the files in
/// the directory; scans nothing and opens no connection.
fn run_report(args: &ReportArgs) -> ExitCode {
    if let Some(f) = args
        .format
        .iter()
        .find(|f| !matches!(f, Format::Cbom | Format::Md | Format::Json))
    {
        return usage(format!(
            "the {} format is not available for `report`; use cbom, md or json",
            f.as_str()
        ));
    }
    let lang = Lang::resolve(args.lang);
    let m = messages(lang);
    let merged = match scoras_pqc::report::load(&args.input) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let written = match output::write_report(
        &merged,
        &args.format,
        &args.out,
        lang,
        args.cbom_spec.unwrap_or_default(),
    ) {
        Ok(w) => w,
        Err(e) => {
            return fail(format!(
                "cannot write reports to {}: {e}",
                args.out.display()
            ));
        }
    };
    if !args.quiet {
        out!("{TOOL_NAME} {VERSION} · report");
        out!(
            "{}",
            fill(
                m.console_report,
                &[
                    ("inputs", &merged.inputs.len()),
                    ("skipped", &merged.skipped.len()),
                    ("findings", &merged.findings.len()),
                    ("endpoints", &merged.endpoints.len()),
                ]
            )
        );
        for note in output::md::report_notes(&merged, m) {
            out!("{note}");
        }
        print_written(&written, m);
    }
    ExitCode::SUCCESS
}

/// One key or certificate on the terminal: what it is, never what it holds.
fn print_item(item: &cert::Item, m: &Messages, lang: Lang, now: i64) {
    let k = &item.material;
    let location = match k.line {
        Some(l) => format!("{}:{l}", item.file),
        None => item.file.clone(),
    };
    let kind = match k.form {
        Form::Certificate => m.certcmd_certificate,
        Form::Request => m.certcmd_request,
        Form::PublicKey => m.certcmd_public_key,
        Form::PrivateKey if k.encrypted => m.certcmd_encrypted_private_key,
        Form::PrivateKey => m.certcmd_private_key,
    };
    out!("{location}  {kind} ({})", k.encoding.as_str());
    let row = |label: &str, value: &str| out!("  {label:<12} {value}");
    if let Some(s) = k.subject_name.as_deref().or(k.subject.as_deref()) {
        row(m.certcmd_subject, s);
    }
    if let Some(s) = &k.issuer_name {
        row(m.certcmd_issuer, s);
    }
    if let Some(s) = &k.serial {
        row(m.certcmd_serial, s);
    }
    if let Some(key) = &k.key {
        row(m.certcmd_key, &key.to_string());
    }
    if let Some(s) = &k.signature {
        row(m.certcmd_signature, s);
    }
    if let Some(s) = &k.kid {
        row(m.certcmd_kid, s);
    }
    if let (Some(from), Some(to)) = (k.not_before, k.not_after) {
        let range = fill(
            m.certcmd_range,
            &[
                ("from", &&clock::rfc3339(from)[..10]),
                ("to", &&clock::rfc3339(to)[..10]),
            ],
        );
        let state = if now < from {
            m.certcmd_not_yet_valid.to_string()
        } else if now > to {
            fill(m.certcmd_expired, &[("days", &((now - to) / 86_400))])
        } else {
            fill(m.certcmd_expires_in, &[("days", &((to - now) / 86_400))])
        };
        row(m.certcmd_validity, &format!("{range} ({state})"));
    }
    let Some(f) = &item.finding else {
        out!("  {}", m.certcmd_unclassified);
        return;
    };
    if f.rule == "classical-certificate"
        && let (Some(d), Some(to)) = (&f.deadline, k.not_after)
    {
        let year: u16 = clock::rfc3339(to)[..4].parse().unwrap_or(0);
        let past = if year > d.disallowed_after {
            Some((m.certcmd_past_disallowed, d.disallowed_after))
        } else if year > d.deprecated_after {
            Some((m.certcmd_past_deprecated, d.deprecated_after))
        } else {
            None
        };
        if let Some((text, after)) = past {
            row(
                m.certcmd_deadline,
                &fill(text, &[("year", &after), ("source", &d.source)]),
            );
        }
    }
    let title = catalog::rule(&f.rule).map_or("", |r| r.title.get(lang));
    out!("  {:<12} {}: {title}", f.severity.as_str(), f.rule);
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
    out!("{TOOL_NAME} {VERSION}");
    out!(
        "Cryptographic inventory and post-quantum readiness for code, configuration and TLS endpoints, by {VENDOR}."
    );
    out!(
        "TLS backend: rustls + aws-lc-rs (offers {} in this order)",
        probe::OFFERED_GROUPS.join(", ")
    );
    out!(
        "Target: {}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    out!("License: Apache-2.0 | {REPO_URL}");
    out!("{}", output::DISCLAIMER);
}
