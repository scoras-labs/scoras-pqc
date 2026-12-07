// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! `.scoras-pqc.toml`: project configuration for `scan`.
//!
//! Looked up from the scan root upward, up to the root of the Git
//! repository; outside a repository, only the scan root is checked.
//! Command-line arguments take precedence over the file, and the file over
//! the defaults. `--no-config` skips it.
//!
//! The file comes with the code being scanned, so it is not trusted:
//! - network targets cannot be set in it (no `tls` or `ssh` section, no
//!   hosts); they come only from arguments, so a repository cannot make a CI
//!   job probe a network;
//! - paths in it are relative to its directory and cannot leave it (no
//!   absolute path, no `..`, no symbolic link that points outside);
//! - unknown keys are an error, never silently ignored.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use clap::ValueEnum;
use serde::Deserialize;

use crate::cli::FailOn;
use scoras_pqc::i18n::Lang;
use scoras_pqc::model::Context;
use scoras_pqc::output::{CbomSpec, Format};

pub const FILE_NAME: &str = ".scoras-pqc.toml";

/// Keys that would name network targets: refused anywhere in the file.
const NETWORK_KEYS: &[&str] = &["tls", "ssh", "targets", "hosts", "endpoints"];

/// Order in which `[scan.contexts]` globs are tried; the first match wins.
/// Same priority as the path heuristics.
const CONTEXT_ORDER: [Context; 6] = [
    Context::Vendor,
    Context::Test,
    Context::Example,
    Context::Docs,
    Context::Generated,
    Context::Production,
];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileToml {
    #[serde(default)]
    scan: ScanToml,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanToml {
    fail_on: Option<String>,
    fail_on_all_contexts: Option<bool>,
    format: Option<Vec<String>>,
    cbom_spec: Option<String>,
    out: Option<String>,
    lang: Option<String>,
    ignore_file: Option<String>,
    baseline: Option<String>,
    exclude: Option<Vec<String>>,
    gitignore: Option<bool>,
    contexts: Option<BTreeMap<String, Vec<String>>>,
}

/// A loaded and validated configuration file.
#[derive(Debug, Default)]
pub struct Config {
    /// Where the file is, relative to the scan root (`.scoras-pqc.toml`,
    /// `../.scoras-pqc.toml`), for reports.
    pub shown: String,
    /// Where the file is, for messages.
    pub path: PathBuf,
    pub fail_on: Option<FailOn>,
    pub fail_on_all_contexts: Option<bool>,
    pub format: Option<Vec<Format>>,
    pub cbom_spec: Option<CbomSpec>,
    pub out: Option<PathBuf>,
    pub lang: Option<Lang>,
    pub ignore_file: Option<PathBuf>,
    /// Baseline file to apply, and the value as written (for reports).
    pub baseline: Option<(PathBuf, String)>,
    /// Extra ignore-file entries.
    pub exclude: Vec<String>,
    pub gitignore: Option<bool>,
    /// Context globs, in [`CONTEXT_ORDER`].
    pub contexts: Vec<(Context, Vec<String>)>,
}

/// Find and load the configuration for a scan root. `Ok(None)` when there is
/// none (or the root does not exist; the scan reports that).
pub fn discover(root: &Path) -> Result<Option<Config>, String> {
    let Ok(abs) = std::fs::canonicalize(root) else {
        return Ok(None);
    };
    let in_repo = scoras_pqc::scan::walk::in_git_repository(&abs);
    for (up, dir) in abs.ancestors().enumerate() {
        let path = dir.join(FILE_NAME);
        if path.is_file() {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let mut c = parse(&text, dir).map_err(|e| format!("{}: {e}", path.display()))?;
            c.shown = format!("{}{FILE_NAME}", "../".repeat(up));
            c.path = path;
            return Ok(Some(c));
        }
        if !in_repo || dir.join(".git").exists() {
            break;
        }
    }
    Ok(None)
}

/// Parse and validate configuration text; `dir` is the file's directory.
pub fn parse(text: &str, dir: &Path) -> Result<Config, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let scan_table = table.get("scan").and_then(|v| v.as_table());
    for key in NETWORK_KEYS {
        if table.contains_key(*key) || scan_table.is_some_and(|t| t.contains_key(*key)) {
            return Err(format!(
                "`{key}`: network targets cannot be set in a project configuration file; pass them as command-line arguments"
            ));
        }
    }
    let file: FileToml = toml::from_str(text).map_err(|e| e.to_string())?;
    let s = file.scan;
    let mut c = Config {
        fail_on_all_contexts: s.fail_on_all_contexts,
        gitignore: s.gitignore,
        exclude: s.exclude.unwrap_or_default(),
        ..Config::default()
    };
    if let Some(v) = s.fail_on {
        c.fail_on = Some(value_enum::<FailOn>("fail_on", &v)?);
    }
    if let Some(list) = s.format {
        let mut formats = Vec::new();
        for v in list {
            let f = value_enum::<Format>("format", &v)?;
            if f == Format::Svg {
                return Err("format: `svg` is available only for `tls`".into());
            }
            formats.push(f);
        }
        if formats.is_empty() {
            return Err("format: the list is empty".into());
        }
        c.format = Some(formats);
    }
    if let Some(v) = s.lang {
        c.lang = Some(value_enum::<Lang>("lang", &v)?);
    }
    if let Some(v) = s.cbom_spec {
        c.cbom_spec = Some(value_enum::<CbomSpec>("cbom_spec", &v)?);
    }
    if let Some(v) = s.out {
        c.out = Some(project_path(dir, "out", &v)?);
    }
    if let Some(v) = s.ignore_file {
        c.ignore_file = Some(project_path(dir, "ignore_file", &v)?);
    }
    if let Some(v) = s.baseline {
        c.baseline = Some((project_path(dir, "baseline", &v)?, v));
    }
    if let Some(map) = s.contexts {
        for key in map.keys() {
            if !Context::ALL.iter().any(|ctx| ctx.as_str() == key) {
                let ids: Vec<&str> = Context::ALL.iter().map(|ctx| ctx.as_str()).collect();
                return Err(format!(
                    "contexts: unknown context `{key}` (expected one of {})",
                    ids.join(", ")
                ));
            }
        }
        for ctx in CONTEXT_ORDER {
            if let Some(globs) = map.get(ctx.as_str()) {
                c.contexts.push((ctx, globs.clone()));
            }
        }
    }
    Ok(c)
}

fn value_enum<T: ValueEnum>(key: &str, value: &str) -> Result<T, String> {
    T::from_str(value, true).map_err(|_| {
        let names: Vec<String> = T::value_variants()
            .iter()
            .filter_map(|v| v.to_possible_value())
            .map(|p| p.get_name().to_string())
            .collect();
        format!(
            "{key}: invalid value `{value}` (expected one of {})",
            names.join(", ")
        )
    })
}

/// A path from the file, relative to `dir` and kept inside it.
fn project_path(dir: &Path, key: &str, value: &str) -> Result<PathBuf, String> {
    let p = Path::new(value);
    let plain = !value.is_empty()
        && !value.starts_with(['/', '\\'])
        && !p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    if !plain {
        return Err(format!(
            "{key}: `{value}` must be a relative path inside the directory of {FILE_NAME} (no absolute path, no `..`)"
        ));
    }
    let joined = dir.join(p);
    // A symbolic link on the way must not lead outside either: resolve the
    // longest part that exists (a dangling link fails to resolve).
    let base = std::fs::canonicalize(dir).map_err(|e| format!("{key}: {e}"))?;
    let mut existing = joined.as_path();
    while existing.symlink_metadata().is_err() {
        match existing.parent() {
            Some(parent) => existing = parent,
            None => break,
        }
    }
    let real = std::fs::canonicalize(existing)
        .map_err(|e| format!("{key}: cannot resolve `{value}`: {e}"))?;
    if !real.starts_with(&base) {
        return Err(format!(
            "{key}: `{value}` leads outside the directory of {FILE_NAME}"
        ));
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("scoras-pqc-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn full_file() {
        let d = tmp("full");
        let text = r#"
[scan]
fail_on = "medium"
fail_on_all_contexts = true
format = ["md", "json", "csv", "cbom"]
cbom_spec = "1.7"
out = "build/pqc"
lang = "pt"
ignore_file = "config/pqc.ignore"
baseline = "pqc-baseline.json"
exclude = ["legacy/", "rule:weak-hash docs/**"]
gitignore = false

[scan.contexts]
test = ["qa/**"]
vendor = ["external/**"]
production = ["src/examples_runtime/**"]
"#;
        let c = parse(text, &d).unwrap();
        assert_eq!(c.fail_on, Some(FailOn::Medium));
        assert_eq!(c.fail_on_all_contexts, Some(true));
        assert_eq!(
            c.format,
            Some(vec![Format::Md, Format::Json, Format::Csv, Format::Cbom])
        );
        assert_eq!(c.cbom_spec, Some(CbomSpec::V1_7));
        assert_eq!(c.out, Some(d.join("build/pqc")));
        assert_eq!(c.lang, Some(Lang::Pt));
        assert_eq!(c.ignore_file, Some(d.join("config/pqc.ignore")));
        assert_eq!(
            c.baseline,
            Some((d.join("pqc-baseline.json"), "pqc-baseline.json".into()))
        );
        assert_eq!(c.exclude, ["legacy/", "rule:weak-hash docs/**"]);
        assert_eq!(c.gitignore, Some(false));
        let order: Vec<Context> = c.contexts.iter().map(|(ctx, _)| *ctx).collect();
        assert_eq!(order, [Context::Vendor, Context::Test, Context::Production]);
        assert!(parse("", &d).unwrap().format.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn network_targets_are_refused() {
        let d = tmp("net");
        for text in [
            "[tls]\ntargets = [\"192.0.2.1:443\"]\n",
            "[ssh]\nhosts = [\"192.0.2.1\"]\n",
            "[scan]\nhosts = [\"intranet.example.com\"]\n",
            "targets = [\"example.com\"]\n",
        ] {
            let e = parse(text, &d).unwrap_err();
            assert!(e.contains("network targets cannot be set"), "{text}: {e}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn invalid_values_are_errors() {
        let d = tmp("invalid");
        let cases = [
            ("[scan]\nfail_on = \"critical\"\n", "fail_on: invalid value"),
            ("[scan]\nformat = [\"svg\"]\n", "only for `tls`"),
            ("[scan]\nformat = []\n", "empty"),
            ("[scan]\nlang = \"fr\"\n", "lang: invalid value"),
            ("[scan]\ncbom_spec = \"1.5\"\n", "cbom_spec: invalid value"),
            ("[scan]\ncolour = true\n", "unknown field"),
            ("[report]\nx = 1\n", "unknown field"),
            (
                "[scan.contexts]\nlibrary = [\"lib/**\"]\n",
                "unknown context",
            ),
            ("[scan]\nout = \"/tmp/x\"\n", "relative path"),
            ("[scan]\nout = \"../x\"\n", "relative path"),
            ("[scan]\nout = \"a/../../x\"\n", "relative path"),
            ("[scan]\nignore_file = \"\"\n", "relative path"),
            ("[scan]\nbaseline = \"../b.json\"\n", "relative path"),
        ];
        for (text, want) in cases {
            let e = parse(text, &d).unwrap_err();
            assert!(e.contains(want), "{text}: {e}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_cannot_lead_outside() {
        let d = tmp("link");
        let outside = tmp("link-outside");
        std::os::unix::fs::symlink(&outside, d.join("reports")).unwrap();
        std::os::unix::fs::symlink(d.join("missing-target"), d.join("dangling")).unwrap();
        for text in [
            "[scan]\nout = \"reports\"\n",
            "[scan]\nout = \"reports/deeper\"\n",
            "[scan]\nout = \"dangling/x\"\n",
        ] {
            assert!(parse(text, &d).is_err(), "{text}");
        }
        std::fs::create_dir_all(d.join("inside")).unwrap();
        std::os::unix::fs::symlink(d.join("inside"), d.join("alias")).unwrap();
        assert!(parse("[scan]\nout = \"alias/r\"\n", &d).is_ok());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn discovery_stops_at_the_repository_root() {
        let d = tmp("discover");
        let repo = d.join("repo");
        let sub = repo.join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        // Above the repository: never read.
        std::fs::write(d.join(FILE_NAME), "[scan]\nlang = \"pt\"\n").unwrap();
        assert!(discover(&sub).unwrap().is_none());
        std::fs::write(repo.join(FILE_NAME), "[scan]\nlang = \"en\"\n").unwrap();
        let c = discover(&sub).unwrap().unwrap();
        assert_eq!(c.lang, Some(Lang::En));
        assert_eq!(c.shown, "../../.scoras-pqc.toml");
        // Outside a repository only the scan root counts.
        let plain = d.join("plain/x");
        std::fs::create_dir_all(&plain).unwrap();
        std::fs::write(d.join("plain").join(FILE_NAME), "").unwrap();
        assert!(discover(&plain).unwrap().is_none());
        assert_eq!(
            discover(&d.join("plain")).unwrap().unwrap().shown,
            FILE_NAME
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
