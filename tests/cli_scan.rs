// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The `scan` subcommand end to end, through the real binary.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

/// Secret values planted in the fixture. None may appear in any output.
const SECRETS: &[&str] = &["q81JmVb20pLx7Rk4TsWz", "Zx81JmVb20pLx7Rk4TsW"];

struct Tree {
    dir: PathBuf,
}

impl Tree {
    fn new(name: &str) -> Tree {
        let dir = std::env::temp_dir().join(format!("scoras-pqc-it-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files: &[(&str, String)] = &[
            (
                "src/crypto.py",
                [
                    "from cryptography.hazmat.primitives.asymmetric import rsa",
                    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                    "h = hashlib.md5(data).hexdigest()",
                    &format!("API_KEY = \"{}\"", SECRETS[0]),
                    "cipher = AES.new(k, AES.MODE_ECB)",
                    "des = describe(item)",
                    "TOKEN=\"$(cat /run/secrets/token)\"",
                ]
                .join("\n"),
            ),
            (
                "src/nginx.conf",
                "ssl_ecdh_curve X25519:prime256v1;\n".into(),
            ),
            ("tests/test_api.py", format!("TOKEN = \"{}\"\n", SECRETS[1])),
            ("legacy/old.py", "k = RSA.generate(1024)\n".into()),
        ];
        for (rel, body) in files {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        Tree { dir }
    }

    fn root(&self) -> &Path {
        &self.dir
    }

    fn out(&self) -> PathBuf {
        self.dir.with_extension("out")
    }

    fn scan(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(self.root())
            .arg("--out")
            .arg(self.out())
            .args(extra)
            .env("LANG", "C")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .output()
            .unwrap()
    }

    fn json(&self) -> Value {
        let text = std::fs::read_to_string(self.out().join("findings.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn rules_at(&self) -> Vec<String> {
        self.json()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                format!(
                    "{}@{}",
                    f["rule"].as_str().unwrap(),
                    f["file"].as_str().unwrap()
                )
            })
            .collect()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_dir_all(self.out());
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

#[test]
fn reports_are_written_and_secrets_never_leak() {
    let t = Tree::new("formats");
    let o = t.scan(&["--format", "md,json,csv"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    for name in ["report.md", "findings.json", "findings.csv"] {
        let body = std::fs::read_to_string(t.out().join(name)).unwrap();
        for s in SECRETS {
            assert!(!body.contains(s), "{name} leaks a secret");
        }
    }
    let stdout = String::from_utf8_lossy(&o.stdout);
    for s in SECRETS {
        assert!(!stdout.contains(s), "terminal output leaks a secret");
    }
    let j = t.json();
    assert_eq!(j["schema_version"], 1);
    assert_eq!(j["kind"], "scan");
    assert_eq!(j["tool"]["vendor"], "Scoras Digital");
    let rules = t.rules_at();
    for expected in [
        "rsa@src/crypto.py",
        "weak-hash@src/crypto.py",
        "hardcoded-secret@src/crypto.py",
        "ecb-mode@src/crypto.py",
        "ecdh-dh@src/nginx.conf",
        "pqc-blocked-by-config@src/nginx.conf",
        "hardcoded-secret@tests/test_api.py",
        "rsa@legacy/old.py",
    ] {
        assert!(
            rules.contains(&expected.to_string()),
            "missing {expected} in {rules:?}"
        );
    }
    // Must-not-fire cases: the variable `des` and a secret read via $(...).
    assert!(
        !rules.iter().any(|r| r.starts_with("weak-cipher@")),
        "{rules:?}"
    );
    assert_eq!(
        rules
            .iter()
            .filter(|r| *r == "hardcoded-secret@src/crypto.py")
            .count(),
        1,
        "{rules:?}"
    );
    // A secret in a test path is low priority.
    let test_secret = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["file"] == "tests/test_api.py")
        .unwrap();
    assert_eq!(test_secret["severity"], "low");
    assert_eq!(test_secret["category"], "secret-in-test");
    assert_eq!(test_secret["context"], "test");
    assert!(!t.out().join("readiness.svg").exists());

    // Classification fields from the catalog reach the JSON.
    let rsa = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "rsa" && f["file"] == "src/crypto.py")
        .unwrap();
    assert_eq!(rsa["family"], "pqc.key-establishment");
    // The import resolves the call in the syntax tree: high confidence and
    // the key size from the call.
    assert_eq!(rsa["confidence"], "high");
    assert_eq!(rsa["detection"], "ast");
    assert_eq!(rsa["context"], "production");
    assert_eq!(rsa["asset"]["primitive"], "key-establishment");
    assert_eq!(rsa["asset"]["algorithm"], "RSA");
    assert_eq!(rsa["asset"]["parameter"], "RSA-2048");
    // `hashlib` is never imported in that file: the pattern finding stays.
    let md5 = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "weak-hash" && f["file"] == "src/crypto.py")
        .unwrap();
    assert_eq!(md5["confidence"], "medium");
    assert_eq!(md5["detection"], "pattern");
    assert_eq!(rsa["quantum_status"], "vulnerable");
    assert_eq!(rsa["deadline"]["disallowed_after"], 2035);
    assert_eq!(rsa["deadline"]["source"], "NIST IR 8547");
    assert!(rsa["replacement"].as_str().unwrap().contains("ML-KEM-768"));
    assert!(rsa.get("classical_status").is_none(), "depends on key size");
}

#[test]
fn ignore_file_suppresses_only_what_it_names() {
    let t = Tree::new("ignore");
    std::fs::write(
        t.root().join(".pqcignore"),
        "# fixture\nlegacy/\nrule:weak-hash\nsrc/crypto.py:5\n",
    )
    .unwrap();
    let o = t.scan(&["--format", "json"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let rules = t.rules_at();
    assert!(
        !rules.iter().any(|r| r.ends_with("@legacy/old.py")),
        "{rules:?}"
    );
    assert!(
        !rules.iter().any(|r| r.starts_with("weak-hash@")),
        "{rules:?}"
    );
    assert!(
        !rules.contains(&"ecb-mode@src/crypto.py".to_string()),
        "{rules:?}"
    );
    // Everything else remains.
    assert!(rules.contains(&"rsa@src/crypto.py".to_string()));
    assert!(rules.contains(&"hardcoded-secret@src/crypto.py".to_string()));
    assert!(rules.contains(&"ecdh-dh@src/nginx.conf".to_string()));
    let s = &t.json()["summary"];
    assert_eq!(s["files_ignored"], 1);
    assert_eq!(s["findings_suppressed"], 2);

    // --no-ignore brings everything back.
    let o = t.scan(&["--format", "json", "--no-ignore"]);
    assert_eq!(code(&o), 0);
    let rules = t.rules_at();
    assert!(rules.contains(&"rsa@legacy/old.py".to_string()));
    assert!(rules.contains(&"weak-hash@src/crypto.py".to_string()));

    // An explicit --ignore file that does not exist is an error.
    let o = t.scan(&["--ignore", "/nonexistent/.pqcignore"]);
    assert_eq!(code(&o), 2);
}

#[test]
fn fail_on_sets_the_exit_code() {
    let t = Tree::new("failon");
    assert_eq!(code(&t.scan(&["--fail-on", "high", "-q"])), 1);
    assert_eq!(code(&t.scan(&["--fail-on", "low", "-q"])), 1);
    std::fs::write(t.root().join(".pqcignore"), "src/\nlegacy/\n").unwrap();
    // Only the low-severity test secret is left, and test code does not
    // count unless --fail-on-all-contexts is given; stderr says so.
    assert_eq!(code(&t.scan(&["--fail-on", "high", "-q"])), 0);
    assert_eq!(code(&t.scan(&["--fail-on", "medium", "-q"])), 0);
    let low = t.scan(&["--fail-on", "low", "-q"]);
    assert_eq!(code(&low), 0);
    assert!(String::from_utf8_lossy(&low.stderr).contains("not gated"));
    let all = ["--fail-on", "low", "--fail-on-all-contexts", "-q"];
    assert_eq!(code(&t.scan(&all)), 1);
    assert_eq!(
        code(&t.scan(&["--fail-on", "medium", "--fail-on-all-contexts", "-q"])),
        0
    );
    assert_eq!(code(&t.scan(&["-q"])), 0, "no --fail-on never fails");
}

#[test]
fn ignore_file_has_two_accepted_names() {
    let t = Tree::new("altname");
    std::fs::write(t.root().join(".scoras-pqcignore"), "legacy/\n").unwrap();
    assert_eq!(code(&t.scan(&["-q", "--format", "json"])), 0);
    assert_eq!(t.json()["summary"]["files_ignored"], 1);
    assert!(!t.rules_at().iter().any(|r| r.ends_with("@legacy/old.py")));
    // Both names at once is ambiguous: refuse instead of picking one.
    std::fs::write(t.root().join(".pqcignore"), "src/\n").unwrap();
    let o = t.scan(&["-q"]);
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("keep one"));
    assert_eq!(code(&t.scan(&["-q", "--no-ignore"])), 0);
}

#[test]
fn gitignore_is_respected_unless_disabled() {
    let t = Tree::new("gitignore");
    let md = || std::fs::read_to_string(t.out().join("report.md")).unwrap();
    std::fs::write(t.root().join(".gitignore"), "legacy/\n").unwrap();
    // Outside a Git repository, .gitignore does not apply (as in Git).
    assert_eq!(code(&t.scan(&["-q", "--format", "json,md"])), 0);
    assert!(t.rules_at().iter().any(|r| r.ends_with("@legacy/old.py")));
    assert_eq!(t.json()["summary"]["gitignore_applied"], false);
    assert!(md().contains("| .gitignore | no Git repository, does not apply |"));
    std::fs::create_dir_all(t.root().join(".git")).unwrap();
    assert_eq!(code(&t.scan(&["-q", "--format", "json,md"])), 0);
    assert!(!t.rules_at().iter().any(|r| r.ends_with("@legacy/old.py")));
    assert_eq!(t.json()["summary"]["gitignore_applied"], true);
    assert!(md().contains("| .gitignore | applied (Git repository) |"));
    assert_eq!(
        code(&t.scan(&["-q", "--format", "json", "--no-gitignore"])),
        0
    );
    assert!(t.rules_at().iter().any(|r| r.ends_with("@legacy/old.py")));
    assert_eq!(t.json()["summary"]["gitignore_applied"], false);
}

fn write_config(t: &Tree, text: &str) {
    std::fs::write(t.root().join(".scoras-pqc.toml"), text).unwrap();
}

#[test]
fn configuration_file_sets_scan_options() {
    let t = Tree::new("config");
    write_config(
        &t,
        "[scan]\nfail_on = \"high\"\nformat = [\"json\", \"md\"]\nexclude = [\"legacy/\"]\n\n[scan.contexts]\nexample = [\"src/nginx.conf\"]\n",
    );
    // fail_on from the file: the RSA key in src/crypto.py is high.
    assert_eq!(code(&t.scan(&["-q"])), 1);
    let j = t.json();
    assert_eq!(j["summary"]["config"], ".scoras-pqc.toml");
    assert_eq!(j["summary"]["files_ignored"], 1);
    let nginx = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["file"] == "src/nginx.conf")
        .unwrap();
    assert_eq!(nginx["context"], "example");
    let md = std::fs::read_to_string(t.out().join("report.md")).unwrap();
    assert!(md.contains("| Configuration file | `.scoras-pqc.toml` |"));
    // Arguments win over the file; --no-config skips it.
    assert_eq!(code(&t.scan(&["-q", "--format", "json", "--no-config"])), 0);
    assert!(t.json()["summary"].get("config").is_none());
    assert_eq!(t.json()["summary"]["files_ignored"], 0);
    // --fail-on-all-contexts can lean on fail_on from the file.
    assert_eq!(code(&t.scan(&["-q", "--fail-on-all-contexts"])), 1);
}

#[test]
fn configuration_file_out_is_relative_to_it() {
    let t = Tree::new("config-out");
    write_config(&t, "[scan]\nout = \"pqc-out\"\nformat = [\"json\"]\n");
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .args(["scan", "-q", "--root"])
        .arg(t.root())
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let text = std::fs::read_to_string(t.root().join("pqc-out/findings.json")).unwrap();
    let j: Value = serde_json::from_str(&text).unwrap();
    // The output directory inside the root is not scanned.
    assert!(
        !j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["file"].as_str().unwrap().starts_with("pqc-out/"))
    );
}

#[test]
fn configuration_file_cannot_set_network_targets_or_escape() {
    let t = Tree::new("config-unsafe");
    let cases = [
        (
            "[tls]\ntargets = [\"192.0.2.1:443\"]\n",
            "network targets cannot be set",
        ),
        ("[scan]\nout = \"../elsewhere\"\n", "relative path"),
        ("[scan]\nout = \"/tmp/elsewhere\"\n", "relative path"),
        ("[scan]\nfail_on = \"never\"\n", "invalid value"),
        ("[scan]\nfailon = \"high\"\n", "unknown field"),
    ];
    for (text, want) in cases {
        write_config(&t, text);
        let o = t.scan(&["-q"]);
        assert_eq!(code(&o), 2, "{text}");
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert!(stderr.contains(want), "{text}: {stderr}");
        assert!(stderr.contains(".scoras-pqc.toml"), "{stderr}");
    }
    // --no-config still scans.
    assert_eq!(code(&t.scan(&["-q", "--no-config"])), 0);
}

#[test]
fn inline_suppressions_need_a_reason_and_expire() {
    let t = Tree::new("inline");
    // Built at run time so this source file holds no marker itself.
    let mark = format!("{}-pqc: ignore[weak-hash]", "scoras");
    std::fs::write(
        t.root().join("src/digest.py"),
        format!(
            "h = hashlib.md5(data).hexdigest()  # {mark} reason=\"legacy interop, tracked\"\n\
             # {mark} reason=\"old exception\" until=2001-01-01\n\
             g = hashlib.sha1(x).hexdigest()\n\
             k = hashlib.md5(y).hexdigest()  # {mark}\n"
        ),
    )
    .unwrap();
    let o = t.scan(&["--format", "json,md"]);
    assert_eq!(code(&o), 0);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        stderr.contains("src/digest.py:4: suppression rejected"),
        "{stderr}"
    );
    assert!(
        stderr.contains("src/digest.py:2: suppression expired after 2001-01-01"),
        "{stderr}"
    );
    let j = t.json();
    let lines: Vec<u64> = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] == "src/digest.py")
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    assert_eq!(
        lines,
        [3, 4],
        "line 1 is suppressed; expired and rejected markers keep theirs"
    );
    assert_eq!(j["summary"]["findings_suppressed_in_code"], 1);
    let marks = j["suppressions"].as_array().unwrap();
    let statuses: Vec<&str> = marks
        .iter()
        .map(|s| s["status"].as_str().unwrap())
        .collect();
    assert_eq!(statuses, ["active", "expired", "rejected"]);
    assert_eq!(marks[0]["reason"], "legacy interop, tracked");
    assert_eq!(marks[0]["findings"][0]["rule"], "weak-hash");
    assert_eq!(
        marks[0]["findings"][0]["fingerprint"]
            .as_str()
            .unwrap()
            .len(),
        32
    );
    assert_eq!(marks[1]["applies_to_line"], 3);
    let md = std::fs::read_to_string(t.out().join("report.md")).unwrap();
    assert!(md.contains("## Suppressed in code"));
    assert!(md.contains("| Findings suppressed in code | 1 |"));
    // --no-ignore applies no suppression at all.
    assert_eq!(code(&t.scan(&["-q", "--format", "json", "--no-ignore"])), 0);
    let j = t.json();
    assert!(j.get("suppressions").is_none());
    assert_eq!(
        j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["file"] == "src/digest.py")
            .count(),
        3
    );
}

#[test]
fn baseline_reports_only_new_findings() {
    let t = Tree::new("baseline");
    let base = t.root().join("pqc-baseline.json");
    let base_arg = base.to_str().unwrap();
    // Accept today's findings; the baseline file sits inside the root and
    // must not produce findings itself.
    assert_eq!(code(&t.scan(&["-q", "--write-baseline", base_arg])), 0);
    let b: Value = serde_json::from_str(&std::fs::read_to_string(&base).unwrap()).unwrap();
    assert_eq!(b["kind"], "scoras-pqc-baseline");
    let accepted = b["entries"].as_array().unwrap().len();
    assert!(accepted > 0);
    let o = t.scan(&[
        "--format",
        "json,md",
        "--baseline",
        base_arg,
        "--fail-on",
        "low",
    ]);
    assert_eq!(
        code(&o),
        0,
        "nothing new: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    let j = t.json();
    assert_eq!(j["findings"].as_array().unwrap().len(), 0);
    assert_eq!(j["summary"]["baseline"]["findings_known"], accepted);
    assert_eq!(j["summary"]["baseline"]["entries_not_reported"], 0);
    let md = std::fs::read_to_string(t.out().join("report.md")).unwrap();
    assert!(md.contains("| Baseline | `"), "{md}");
    // A new finding fails the gate; a removed file shows as not reported.
    std::fs::write(t.root().join("src/new.py"), "k = RSA.generate(2048)\n").unwrap();
    std::fs::remove_file(t.root().join("legacy/old.py")).unwrap();
    assert_eq!(
        code(&t.scan(&["-q", "--baseline", base_arg, "--fail-on", "high"])),
        1
    );
    let j = t.json();
    let files: Vec<&str> = j["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(files, ["src/new.py"]);
    assert_eq!(j["summary"]["baseline"]["entries_not_reported"], 1);
    // From the configuration file too; a missing baseline is an error.
    write_config(&t, "[scan]\nbaseline = \"pqc-baseline.json\"\n");
    assert_eq!(code(&t.scan(&["-q"])), 0);
    assert_eq!(t.json()["summary"]["baseline"]["file"], "pqc-baseline.json");
    assert_eq!(
        code(&t.scan(&["-q", "--baseline", "/nonexistent/b.json"])),
        2
    );
}

#[test]
fn terminal_shows_the_summary_first() {
    let t = Tree::new("summary");
    let full = t.scan(&[]);
    let stdout = String::from_utf8_lossy(&full.stdout);
    let at = |s: &str| {
        stdout
            .find(s)
            .unwrap_or_else(|| panic!("{s} missing:\n{stdout}"))
    };
    assert!(at("Summary") < at("Top priorities (production code)"));
    assert!(at("Top priorities") < at("Findings, highest priority first"));
    assert!(stdout.contains("algorithm(s):"), "{stdout}");
    assert!(
        stdout.contains("AES.MODE_ECB"),
        "the full list shows evidence"
    );
    // --summary leaves out the list; the reports stay complete.
    let short = t.scan(&["--summary", "--format", "json"]);
    assert_eq!(code(&short), 0);
    let stdout = String::from_utf8_lossy(&short.stdout);
    assert!(stdout.contains("Top priorities"), "{stdout}");
    assert!(!stdout.contains("Findings, highest priority first"));
    assert!(!stdout.contains("AES.MODE_ECB"));
    assert!(t.json()["findings"].as_array().unwrap().len() > 5);
    assert_eq!(code(&t.scan(&["--summary", "-q"])), 3, "conflicting flags");
}

#[test]
fn quiet_prints_nothing_on_success() {
    let t = Tree::new("quiet");
    let o = t.scan(&["-q"]);
    assert_eq!(code(&o), 0);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.is_empty());
}

#[test]
fn invalid_arguments_exit_3() {
    let t = Tree::new("usage");
    assert_eq!(code(&t.scan(&["--format", "svg"])), 3);
    assert_eq!(code(&t.scan(&["--format", "pdf"])), 3);
    assert_eq!(code(&t.scan(&["--fail-on", "critical"])), 3);
    assert_eq!(code(&t.scan(&["--no-such-flag"])), 3);
    let bin = env!("CARGO_BIN_EXE_scoras-pqc");
    let run = |args: &[&str]| code(&Command::new(bin).args(args).output().unwrap());
    assert_eq!(run(&["frobnicate"]), 3, "unknown subcommand");
    assert_eq!(run(&[]), 3, "no subcommand");
    assert_eq!(run(&["tls"]), 3, "tls without a target");
    assert_eq!(run(&["--help"]), 0);
    assert_eq!(run(&["--version"]), 0);
    assert_eq!(run(&["scan", "--help"]), 0);
}

#[test]
fn execution_failures_exit_2() {
    let bin = env!("CARGO_BIN_EXE_scoras-pqc");
    let o = Command::new(bin)
        .args(["scan", "--root", "/nonexistent/scoras-pqc-root"])
        .output()
        .unwrap();
    assert_eq!(code(&o), 2, "missing root");
    let t = Tree::new("failure");
    assert_eq!(
        code(&t.scan(&["--ignore", "/nonexistent/.pqcignore", "--fail-on", "low"])),
        2,
        "an execution failure takes precedence over --fail-on"
    );
}

#[test]
fn portuguese_report() {
    let t = Tree::new("lang");
    let o = t.scan(&["--format", "md", "--lang", "pt"]);
    assert_eq!(code(&o), 0);
    let md = std::fs::read_to_string(t.out().join("report.md")).unwrap();
    assert!(
        md.starts_with("# Relatório de varredura do Scoras PQC"),
        "{md}"
    );
    assert!(md.contains("não é certificação nem auditoria"));
    // Locale fallback picks Portuguese too.
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("scan")
        .arg("--root")
        .arg(t.root())
        .arg("--out")
        .arg(t.out())
        .args(["--format", "md", "-q"])
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env("LANG", "pt_BR.UTF-8")
        .output()
        .unwrap();
    assert_eq!(code(&o), 0);
    let md = std::fs::read_to_string(t.out().join("report.md")).unwrap();
    assert!(md.starts_with("# Relatório"), "{md}");
}

#[test]
fn output_directory_inside_the_root_is_not_scanned() {
    let t = Tree::new("outinside");
    let out = t.root().join("report");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
            .arg("scan")
            .arg("--root")
            .arg(t.root())
            .arg("--out")
            .arg(&out)
            .args(["--format", "json,csv", "-q"])
            .output()
            .unwrap()
    };
    assert_eq!(code(&run()), 0);
    let first = std::fs::read_to_string(out.join("findings.json")).unwrap();
    assert_eq!(code(&run()), 0);
    let second = std::fs::read_to_string(out.join("findings.json")).unwrap();
    let count = |s: &str| serde_json::from_str::<Value>(s).unwrap()["summary"]["findings"].clone();
    assert_eq!(
        count(&first),
        count(&second),
        "reports must not scan themselves"
    );
}

#[test]
fn lockfiles_are_not_configuration() {
    let t = Tree::new("lockfiles");
    // A package named after an algorithm, in a lockfile and in the manifest
    // that asks for it.
    let lock = r#"{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/ecdsa-sig-formatter": {
      "version": "1.0.11",
      "resolved": "https://registry.example.org/ecdsa-sig-formatter/-/ecdsa-sig-formatter-1.0.11.tgz"
    }
  }
}
"#;
    std::fs::write(t.root().join("package-lock.json"), lock).unwrap();
    std::fs::write(
        t.root().join("pnpm-lock.yaml"),
        "packages:\n  ecdsa-sig-formatter@1.0.11:\n    resolution: {integrity: sha512-example}\n",
    )
    .unwrap();
    assert_eq!(code(&t.scan(&["--format", "json", "-q"])), 0);
    let at = t.rules_at();
    assert!(
        !at.iter()
            .any(|r| r.ends_with("-lock.json") || r.ends_with("-lock.yaml")),
        "lockfiles must not be read: {at:?}"
    );
    // The rest of the tree is scanned as before.
    assert!(at.iter().any(|r| r == "rsa@src/crypto.py"), "{at:?}");
}

#[test]
fn version_names_the_vendor() {
    let o = Command::new(env!("CARGO_BIN_EXE_scoras-pqc"))
        .arg("version")
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.starts_with("Scoras PQC "), "{s}");
    assert!(s.contains("Scoras Digital"));
    assert!(s.contains("not a certification or audit"));
}

/// `scoras-pqc ... | head` closes the pipe early. That is not an error: the
/// binary must not panic, and the exit code stays the one the run earned.
#[cfg(unix)]
#[test]
fn closed_stdout_is_not_a_crash() {
    use std::process::Stdio;
    let bin = env!("CARGO_BIN_EXE_scoras-pqc");
    let t = Tree::new("pipe");
    let cases: Vec<(Vec<String>, i32)> = vec![
        (vec!["version".into()], 0),
        (
            [
                "scan",
                "--root",
                t.root().to_str().unwrap(),
                "--out",
                t.out().to_str().unwrap(),
                "--format",
                "json",
            ]
            .map(String::from)
            .to_vec(),
            0,
        ),
    ];
    for (args, expected) in cases {
        let mut child = Command::new(bin)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Close the read end before the binary prints anything.
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert_eq!(code(&out), expected, "{args:?}: {stderr}");
    }
}

#[test]
fn findings_outside_production_have_their_own_section() {
    let t = Tree::new("contexts");
    assert_eq!(code(&t.scan(&["-q"])), 0);
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(t.out().join("findings.json")).unwrap())
            .unwrap();
    let by = &json["summary"]["by_context"];
    assert_eq!(by["test"], 1, "{by}");
    assert!(by["production"].as_u64().unwrap() >= 5, "{by}");
    for k in ["vendor", "generated", "docs", "example"] {
        assert_eq!(by[k], 0, "{k}");
    }
    let md = std::fs::read_to_string(t.out().join("report.md")).unwrap();
    let (main, outside) = md
        .split_once("## Findings outside production code")
        .expect("outside section");
    assert!(outside.contains("tests/test_api.py"));
    assert!(outside.contains("| Context |"));
    assert!(
        !main.contains("`tests/test_api.py"),
        "test finding in the main table"
    );
    assert!(main.contains("do not count for --fail-on"));
}
