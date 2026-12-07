// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! OpenSSH configuration (`sshd_config`, `ssh_config`): one `Keyword
//! arguments` per line (`Keyword=arguments` is accepted too), keywords are
//! case-insensitive, `#` starts a comment, and `Host` and `Match` lines open
//! a block that lasts until the next one. Read: the algorithm lists
//! `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` (and its
//! older name, and the host-based and CA forms) and `Ciphers`.
//!
//! An algorithm list replaces the defaults of the installed OpenSSH, or
//! changes them when it starts with `+` (add), `-` (remove, with wildcards)
//! or `^` (put first). What the defaults are depends on the version; since
//! OpenSSH 9.0 they include a hybrid post-quantum key exchange, so a list
//! that only adds or reorders does not rule it out, and one that removes
//! every hybrid method does.

use crate::algorithms::{self, Resolved};
use crate::model::Primitive;

use super::openssl::{is_post_quantum_group, is_templated};
use super::{Directive, Setting, Software, words};

/// Lists of signature algorithms, for host keys, user keys and certificates.
const SIGNATURE_LISTS: &[&str] = &[
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "hostbasedacceptedalgorithms",
    "hostbasedacceptedkeytypes",
    "casignaturealgorithms",
];

/// The hybrid post-quantum key-exchange methods of OpenSSH.
const HYBRIDS: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

/// Names of SSH ciphers: `Ciphers` is a keyword of other formats too, so a
/// cipher list counts only when it has at least one of these.
const CIPHERS: &[&str] = &[
    "3des-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "chacha20-poly1305@openssh.com",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "blowfish-cbc",
    "cast128-cbc",
];

/// How a list relates to the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Replace,
    Add,
    Remove,
    First,
}

/// The form and the names of an algorithm list.
fn list(value: &str) -> (Form, Vec<String>) {
    let (form, rest) = match value.chars().next() {
        Some('+') => (Form::Add, &value[1..]),
        Some('-') => (Form::Remove, &value[1..]),
        Some('^') => (Form::First, &value[1..]),
        _ => (Form::Replace, value),
    };
    let names = rest
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    (form, names)
}

/// Whether `pattern` (with `*` and `?`, as in a `-` list) matches `name`.
fn matches(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some(b'*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some(b'?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

/// The catalog entry of an SSH key-exchange method
/// (`curve25519-sha256@libssh.org`, `diffie-hellman-group14-sha256`).
pub(super) fn key_exchange(name: &str) -> Option<Resolved> {
    let base = name.split('@').next().unwrap_or(name);
    let known = |n: &str| algorithms::lookup(n, Primitive::KeyEstablishment);
    known(base).or_else(|| {
        let lower = base.to_ascii_lowercase();
        if lower.starts_with("curve25519") {
            known("X25519")
        } else if lower.starts_with("diffie-hellman") {
            known("DH")
        } else if lower.starts_with("ecdh-") {
            known("ECDH")
        } else {
            None
        }
    })
}

/// The catalog entry of an SSH signature algorithm: a key type
/// (`ssh-ed25519`), a signature scheme (`rsa-sha2-512`), their certificate
/// forms (`-cert-v01@openssh.com`) and their security-key forms (`sk-`).
pub(super) fn signature(name: &str) -> Option<Resolved> {
    let lower = name.to_ascii_lowercase();
    let base = lower.split('@').next().unwrap_or(&lower);
    let base = base.strip_prefix("sk-").unwrap_or(base);
    let base = base.strip_suffix("-cert-v01").unwrap_or(base);
    let known = |n: &str| algorithms::lookup(n, Primitive::Signature);
    if base == "ssh-rsa" || base.starts_with("rsa-sha2-") {
        known("ssh-rsa")
    } else if base.starts_with("ecdsa-sha2-") {
        known("ECDSA")
    } else if base == "ssh-ed25519" || base == "ssh-dss" {
        known(base)
    } else {
        None
    }
}

fn kex(value: &str) -> Option<Setting> {
    let (form, mut names) = list(value);
    // Protocol extensions negotiated in the same list are not methods.
    names.retain(|n| !n.starts_with("ext-info-") && !n.starts_with("kex-strict-"));
    if names.is_empty() {
        return None;
    }
    Some(match form {
        Form::Replace => Setting::Groups(names),
        Form::Remove => {
            let removed = |h: &&str| names.iter().any(|p| matches(p, h));
            if HYBRIDS.iter().all(removed) {
                Setting::NoHybrid
            } else {
                Setting::Removes
            }
        }
        Form::Add | Form::First => {
            if names.iter().any(|n| is_post_quantum_group(n)) {
                Setting::Groups(names)
            } else {
                Setting::KeyExchange(names)
            }
        }
    })
}

fn signatures(value: &str) -> Option<Setting> {
    let (form, names) = list(value);
    if names.is_empty() {
        return None;
    }
    Some(if form == Form::Remove {
        Setting::Removes
    } else {
        Setting::Signatures(names)
    })
}

fn ciphers(value: &str) -> Option<Setting> {
    let (form, names) = list(value);
    let known = |n: &String| CIPHERS.contains(&n.to_ascii_lowercase().as_str());
    if !names.iter().any(known) {
        return None;
    }
    if form == Form::Remove {
        return Some(Setting::Removes);
    }
    let mut weak: Vec<&'static str> = Vec::new();
    for n in &names {
        let n = n.to_ascii_lowercase();
        let w = if n.starts_with("3des") {
            "3DES"
        } else if n.starts_with("arcfour") {
            "RC4"
        } else {
            continue;
        };
        if !weak.contains(&w) {
            weak.push(w);
        }
    }
    Some(Setting::Ciphers(weak))
}

/// The keyword and the arguments of a line; `None` for a blank line or a
/// comment.
fn statement(raw: &str) -> Option<(&str, Vec<String>)> {
    let line = raw.trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (keyword, rest) = line.split_at(end);
    if keyword.is_empty() || !keyword.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    Some((keyword, words(rest, true)))
}

/// The algorithm lists of an OpenSSH configuration file.
pub fn directives(text: &str) -> Vec<Directive> {
    let mut out = Vec::new();
    let mut scope: Option<String> = None;
    for (n, raw) in text.lines().enumerate() {
        let Some((keyword, args)) = statement(raw) else {
            continue;
        };
        let key = keyword.to_ascii_lowercase();
        if key == "host" || key == "match" {
            scope = Some(format!("{keyword} {}", args.join(" ")));
            continue;
        }
        let Some(value) = args.first() else {
            continue;
        };
        if is_templated(value) || value.contains('$') {
            continue;
        }
        let setting = match key.as_str() {
            "kexalgorithms" => kex(value),
            "ciphers" => ciphers(value),
            k if SIGNATURE_LISTS.contains(&k) => signatures(value),
            _ => None,
        };
        if let Some(setting) = setting {
            out.push(Directive {
                software: Software::Openssh,
                line: n + 1,
                end_line: n + 1,
                name: keyword.to_string(),
                scope: scope.clone(),
                settings: vec![setting],
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Directive {
        let d = directives(text);
        assert_eq!(d.len(), 1, "{text}: {d:?}");
        d.into_iter().next().unwrap()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn key_exchange_lists() {
        // A list replaces the defaults.
        let d = one("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n");
        assert_eq!(
            d.settings,
            [Setting::Groups(names(&[
                "curve25519-sha256",
                "ecdh-sha2-nistp256"
            ]))]
        );
        let d = one("kexalgorithms=mlkem768x25519-sha256,curve25519-sha256\n");
        assert_eq!(d.name, "kexalgorithms");
        assert!(matches!(&d.settings[0], Setting::Groups(g) if g.len() == 2));
        // `+` and `^` keep the defaults: only what they name is reported.
        let d = one("KexAlgorithms +diffie-hellman-group1-sha1\n");
        assert_eq!(
            d.settings,
            [Setting::KeyExchange(names(&["diffie-hellman-group1-sha1"]))]
        );
        let d = one("KexAlgorithms ^sntrup761x25519-sha512@openssh.com\n");
        assert!(matches!(&d.settings[0], Setting::Groups(_)));
        // `-` removes: the names are not uses, unless every hybrid goes.
        let d = one("KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1\n");
        assert_eq!(d.settings, [Setting::Removes]);
        let d = one("KexAlgorithms -sntrup761x25519*,mlkem768x25519-sha256\n");
        assert_eq!(d.settings, [Setting::NoHybrid]);
        let d = one("KexAlgorithms -sntrup761x25519-sha512@openssh.com\n");
        assert_eq!(d.settings, [Setting::Removes]);
        // Protocol extensions are not methods.
        let d = one("KexAlgorithms curve25519-sha256,kex-strict-s-v00@openssh.com\n");
        assert_eq!(d.settings, [Setting::Groups(names(&["curve25519-sha256"]))]);
    }

    #[test]
    fn signature_and_cipher_lists() {
        let d = one("HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n");
        assert_eq!(
            d.settings,
            [Setting::Signatures(names(&["ssh-ed25519", "rsa-sha2-512"]))]
        );
        let d = one("PubkeyAcceptedKeyTypes +ssh-rsa\n");
        assert_eq!(d.settings, [Setting::Signatures(names(&["ssh-rsa"]))]);
        let d = one("PubkeyAcceptedAlgorithms -ssh-rsa,ssh-dss\n");
        assert_eq!(d.settings, [Setting::Removes]);
        let d = one("Ciphers aes256-gcm@openssh.com,3des-cbc,arcfour\n");
        assert_eq!(d.settings, [Setting::Ciphers(vec!["3DES", "RC4"])]);
        let d = one("Ciphers -3des-cbc\n");
        assert_eq!(d.settings, [Setting::Removes]);
        // `Ciphers` of another format.
        assert_eq!(directives("Ciphers HIGH:!aNULL\n"), []);
    }

    #[test]
    fn blocks_comments_and_values_from_elsewhere() {
        let text = "\
# KexAlgorithms diffie-hellman-group1-sha1
Port 22
KexAlgorithms \"curve25519-sha256\"   # the only one the old clients have

Match User backup
    PubkeyAcceptedAlgorithms +ssh-rsa

Host *.legacy.example.com
    KexAlgorithms +diffie-hellman-group14-sha1
    HostKeyAlgorithms {{ host_key_algorithms }}
";
        let d = directives(text);
        assert_eq!(
            d.iter()
                .map(|d| (d.line, d.name.as_str(), d.scope.as_deref()))
                .collect::<Vec<_>>(),
            [
                (3, "KexAlgorithms", None),
                (6, "PubkeyAcceptedAlgorithms", Some("Match User backup")),
                (9, "KexAlgorithms", Some("Host *.legacy.example.com")),
            ]
        );
    }

    #[test]
    fn names_in_the_catalog() {
        let kex = |n: &str| key_exchange(n).map(|r| r.algorithm.name.as_str());
        assert_eq!(kex("curve25519-sha256"), Some("X25519"));
        assert_eq!(kex("curve25519-sha256@libssh.org"), Some("X25519"));
        assert_eq!(kex("ecdh-sha2-nistp384"), Some("ECDH"));
        assert_eq!(kex("diffie-hellman-group16-sha512"), Some("DH"));
        assert_eq!(kex("X25519"), Some("X25519"));
        assert_eq!(kex("unknown-method"), None);
        let sig = |n: &str| signature(n).map(|r| r.algorithm.name.as_str());
        assert_eq!(sig("ssh-rsa"), Some("RSA"));
        assert_eq!(sig("rsa-sha2-512-cert-v01@openssh.com"), Some("RSA"));
        assert_eq!(sig("ecdsa-sha2-nistp256"), Some("ECDSA"));
        assert_eq!(sig("sk-ssh-ed25519@openssh.com"), Some("EdDSA"));
        assert_eq!(sig("ssh-dss"), Some("DSA"));
        assert_eq!(sig("*"), None);
    }

    #[test]
    fn wildcards() {
        assert!(matches(
            "sntrup761x25519*",
            "sntrup761x25519-sha512@openssh.com"
        ));
        assert!(matches("*", "mlkem768x25519-sha256"));
        assert!(matches("mlkem768x25519-sha25?", "mlkem768x25519-sha256"));
        assert!(!matches("sntrup*", "mlkem768x25519-sha256"));
        assert!(!matches("mlkem768x25519", "mlkem768x25519-sha256"));
    }
}
