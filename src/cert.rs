// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The `cert` command: the keys and certificates in the files given, read by
//! their format whatever the file is called. Read-only and offline, like
//! `scan`, and with the same findings.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::keys::Material;
use crate::model::{Context, Finding};
use crate::scan::walk::{MAX_FILE_BYTES, path_context};
use crate::scan::{keyfile, sort_findings};

/// The argument that reads standard input.
pub const STDIN_ARG: &str = "-";
/// The name standard input takes in reports.
pub const STDIN_NAME: &str = "stdin";

/// One key or certificate.
#[derive(Debug)]
pub struct Item {
    /// The file as given (`stdin` for standard input), `/`-separated.
    pub file: String,
    pub material: Material,
    /// Its finding; `None` when its algorithm is not classified.
    pub finding: Option<Finding>,
}

/// Everything `cert` found.
#[derive(Debug)]
pub struct CertResult {
    /// In the order of the files given, and of their content.
    pub items: Vec<Item>,
    /// Every finding, with fingerprints, sorted as `scan` sorts them.
    pub findings: Vec<Finding>,
    /// Files in which no key or certificate was found.
    pub empty: Vec<String>,
    pub files_read: usize,
    pub duration: Duration,
}

/// The name of an argument in reports: as given, without a leading `./`.
pub fn shown_name(arg: &str) -> String {
    if arg == STDIN_ARG {
        return STDIN_NAME.to_string();
    }
    let mut s = arg.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s
}

/// Read every file given (`-` is standard input) and parse what it holds.
/// Fails on the first file that cannot be read or is larger than `scan`
/// reads (2 MB).
pub fn inspect(files: &[String], stdin: &mut dyn Read) -> Result<CertResult, String> {
    let started = Instant::now();
    let mut items = Vec::new();
    let mut empty = Vec::new();
    for arg in files {
        let name = shown_name(arg);
        let (bytes, context) = if arg == STDIN_ARG {
            (read_limited(stdin, &name)?, Context::Production)
        } else {
            let path = Path::new(arg);
            let file = std::fs::File::open(path).map_err(|e| format!("cannot read {arg}: {e}"))?;
            (read_limited(&mut &file, &name)?, path_context(&name))
        };
        let found = keyfile::inspect(&name, context, &bytes);
        if found.is_empty() {
            empty.push(name.clone());
        }
        items.extend(found.into_iter().map(|(material, finding)| Item {
            file: name.clone(),
            material,
            finding,
        }));
    }
    // Fingerprints over every finding in input order, as `scan` does, then
    // back onto the items.
    let mut findings: Vec<Finding> = items.iter().filter_map(|i| i.finding.clone()).collect();
    crate::fingerprint::assign(&mut findings);
    let mut assigned = findings.iter();
    for f in items.iter_mut().filter_map(|i| i.finding.as_mut()) {
        if let Some(a) = assigned.next() {
            f.fingerprint.clone_from(&a.fingerprint);
        }
    }
    sort_findings(&mut findings);
    Ok(CertResult {
        items,
        findings,
        empty,
        files_read: files.len(),
        duration: started.elapsed(),
    })
}

/// The whole input, up to the size `scan` reads.
fn read_limited(input: &mut dyn Read, name: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {name}: {e}"))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "{name} is larger than {} MB, the most that is read",
            MAX_FILE_BYTES / 1_000_000
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Form;

    const SSH_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV4YW1wbGUtZWQyNTUxOS1wdWJsaWMta2V5LTMyYg== deploy@example.com\n";

    #[test]
    fn names_as_given() {
        assert_eq!(shown_name("./certs/ca.pem"), "certs/ca.pem");
        assert_eq!(shown_name("././a.crt"), "a.crt");
        assert_eq!(shown_name("/etc/ssl/a.crt"), "/etc/ssl/a.crt");
        assert_eq!(shown_name("-"), "stdin");
    }

    #[test]
    fn standard_input_and_empty_files() {
        let dir = std::env::temp_dir().join(format!("scoras-pqc-cert-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, "nothing here\n").unwrap();
        let notes = notes.to_str().unwrap().to_string();
        let r = inspect(
            &[STDIN_ARG.to_string(), notes.clone()],
            &mut SSH_KEY.as_bytes(),
        )
        .unwrap();
        assert_eq!(r.files_read, 2);
        // Reports use `/` separators on every system.
        assert_eq!(r.empty, [shown_name(&notes)]);
        assert_eq!(r.items.len(), 1);
        let item = &r.items[0];
        assert_eq!(item.file, "stdin");
        assert_eq!(item.material.form, Form::PublicKey);
        let f = item.finding.as_ref().unwrap();
        assert_eq!(f.rule, "classical-public-key");
        assert_eq!(f.file.as_deref(), Some("stdin"));
        assert_eq!(f.fingerprint.len(), 32);
        assert_eq!(r.findings[0].fingerprint, f.fingerprint);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_and_oversized_inputs_fail() {
        let missing = inspect(&["/nonexistent/scoras-pqc.pem".into()], &mut &b""[..]);
        assert!(missing.unwrap_err().starts_with("cannot read"));
        let big = vec![b'a'; MAX_FILE_BYTES as usize + 1];
        let err = inspect(&[STDIN_ARG.into()], &mut &big[..]).unwrap_err();
        assert!(err.contains("larger than 2 MB"), "{err}");
    }
}
