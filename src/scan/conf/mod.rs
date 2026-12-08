// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Dedicated parsers for the TLS settings of server configuration files:
//! nginx, Apache httpd and HAProxy, of the OpenSSL configuration file they
//! inherit from (`openssl.cnf`), and for the algorithm lists of OpenSSH
//! (`sshd_config`, `ssh_config`). Each parser reads the directives that
//! set protocol versions, key-exchange groups and cipher strings, with the
//! syntax of its software (blocks, containers, sections, quoting, comments),
//! and says what the directive leaves enabled: whether the server can still
//! accept TLS 1.0 or 1.1, whether its group list allows a hybrid
//! post-quantum key exchange, and which broken ciphers it turns on.
//!
//! A directive the parsers understand takes over the pattern findings of
//! the same subject on its lines: `ssl_ciphers HIGH:!MD5:!RC4` excludes
//! those algorithms, so it is not a use of them. Directives whose value is
//! not in the file (template variables) are left to the patterns.

pub mod apache;
pub mod cnf;
pub mod haproxy;
pub mod nginx;
pub mod openssl;
pub mod ssh;

use crate::algorithms;
use crate::catalog;
use crate::model::{Category, Confidence, ConfigSetting, Context, Detection, Finding, Primitive};
use openssl::Version;

use super::walk::{Candidate, FileKind};

/// What one directive decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    /// The protocol versions left enabled, oldest first.
    Protocols(Vec<Version>),
    /// The key-exchange groups allowed, in order.
    Groups(Vec<String>),
    /// The broken ciphers a cipher string turns on (possibly none).
    Ciphers(Vec<&'static str>),
    /// Key-exchange methods added to the defaults of the software, or put
    /// ahead of them: the defaults stay.
    KeyExchange(Vec<String>),
    /// Every hybrid post-quantum key exchange is removed from the defaults.
    NoHybrid,
    /// The signature algorithms a list enables.
    Signatures(Vec<String>),
    /// A list that only removes algorithms from the defaults: what it
    /// names is not in use.
    Removes,
    /// TLS 1.3 is left disabled, and with it every hybrid key exchange,
    /// which exists only in TLS 1.3. The versions that stay enabled, when
    /// the directive says them.
    WithoutTls13(Vec<Version>),
}

impl Setting {
    /// The pattern rules whose findings on the directive's lines this
    /// setting replaces.
    fn takes_over(&self) -> &'static [&'static str] {
        match self {
            Self::Protocols(_) => &["tls-legacy-version"],
            Self::Groups(_) | Self::KeyExchange(_) => {
                &["pqc-blocked-by-config", "ecdh-dh", "ecdsa-eddsa-dsa"]
            }
            Self::Ciphers(_) => &["weak-cipher", "weak-hash", "ecb-mode"],
            Self::Signatures(_) => &["rsa", "ecdsa-eddsa-dsa"],
            Self::WithoutTls13(_) => &[],
            Self::NoHybrid | Self::Removes => &[
                "pqc-blocked-by-config",
                "ecdh-dh",
                "ecdsa-eddsa-dsa",
                "rsa",
                "weak-cipher",
                "weak-hash",
                "ecb-mode",
            ],
        }
    }
}

/// The software a configuration file is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Software {
    Nginx,
    Apache,
    Haproxy,
    Openssl,
    Openssh,
}

impl Software {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nginx => "nginx",
            Self::Apache => "apache",
            Self::Haproxy => "haproxy",
            Self::Openssl => "openssl",
            Self::Openssh => "openssh",
        }
    }
}

/// One directive with TLS settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub software: Software,
    /// 1-based line of the directive name.
    pub line: usize,
    /// Last line of the directive (statements may span lines).
    pub end_line: usize,
    /// The directive as written (`ssl_protocols`, `SSLProtocol`, `bind`).
    pub name: String,
    /// The block it is written in (`server example.com`, `VirtualHost
    /// *:443`, `frontend web`); `None` at the top level.
    pub scope: Option<String>,
    pub settings: Vec<Setting>,
}

/// A cheap test before parsing: the text names a TLS directive of one of
/// the supported servers.
pub fn may_configure_tls(text: &str) -> bool {
    [
        "ssl",
        "SSL",
        "Ssl",
        "ciphers",
        "curves",
        "ecdhe",
        // `SSL_CONF` commands of an OpenSSL configuration file.
        "Groups",
        "Curves",
        "Protocol",
        "CipherString",
        // Algorithm lists of OpenSSH.
        "Algorithms",
        "KeyTypes",
        "Ciphers",
    ]
    .iter()
    .any(|m| text.contains(m))
}

/// A set of protocol versions without TLS 1.3 also rules out the hybrid
/// key exchange: say so next to the versions.
pub(crate) fn without_tls13(settings: &mut Vec<Setting>) {
    let lacking: Vec<Vec<Version>> = settings
        .iter()
        .filter_map(|s| match s {
            Setting::Protocols(v) if !v.is_empty() && !v.contains(&Version::Tls13) => {
                Some(v.clone())
            }
            _ => None,
        })
        .collect();
    settings.extend(lacking.into_iter().map(Setting::WithoutTls13));
}

/// Every TLS directive the parsers understand, in the order of the parsers.
pub fn directives(text: &str) -> Vec<Directive> {
    let mut d = nginx::directives(text);
    d.extend(apache::directives(text));
    d.extend(haproxy::directives(text));
    for directive in &mut d {
        without_tls13(&mut directive.settings);
    }
    // The OpenSSL file reads `MinProtocol` and `MaxProtocol` together.
    d.extend(cnf::directives(text));
    d.extend(ssh::directives(text));
    d
}

/// Replace the pattern findings on parsed directives with what the
/// directives decide.
pub fn merge(c: &Candidate, text: &str, context: Context, found: &mut Vec<Finding>) {
    let directives = directives(text);
    if directives.is_empty() {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    // A comment line of a server configuration is not a setting: names of
    // algorithms there are not uses (secrets still are reported).
    found.retain(|f| {
        let comment = f
            .line
            .and_then(|l| lines.get(l - 1))
            .is_some_and(|l| l.trim_start().starts_with('#'));
        !(comment && f.detection == Detection::Pattern && !holds_secret(f.category))
    });
    let mut parsed: Vec<Finding> = Vec::new();
    for d in &directives {
        let Some(&line) = lines.get(d.line - 1) else {
            continue;
        };
        let on_directive = |f: &Finding| f.line.is_some_and(|l| l >= d.line && l <= d.end_line);
        for s in &d.settings {
            let taken = s.takes_over();
            found.retain(|f| !(on_directive(f) && taken.contains(&f.rule.as_str())));
            if let Setting::Groups(groups) = s
                && groups.iter().any(|g| openssl::is_post_quantum_group(g))
            {
                // A hybrid group list: the adoption signal, with the setting.
                match found
                    .iter_mut()
                    .find(|f| on_directive(f) && f.rule == "pqc-adoption")
                {
                    Some(f) => {
                        f.config = Some(setting(d, s));
                        f.confidence = Confidence::High;
                        f.detection = Detection::Parsed;
                    }
                    None => parsed.push(adoption(c, context, d, s, line, groups)),
                }
                continue;
            }
            for f in findings(c, context, d, s, line) {
                if !parsed.iter().any(|p| p.line == f.line && p.rule == f.rule) {
                    parsed.push(f);
                }
            }
        }
    }
    found.extend(parsed);
}

fn holds_secret(c: Category) -> bool {
    matches!(
        c,
        Category::Secret | Category::SecretInTest | Category::HardcodedKey
    )
}

/// The structured setting reports carry.
fn setting(d: &Directive, s: &Setting) -> ConfigSetting {
    let mut out = ConfigSetting {
        software: d.software.as_str().to_string(),
        directive: d.name.clone(),
        scope: d.scope.clone(),
        protocols: Vec::new(),
        groups: Vec::new(),
        hybrid: None,
    };
    match s {
        Setting::Protocols(v) => {
            out.protocols = v.iter().map(|v| v.as_str().to_string()).collect();
        }
        Setting::Groups(g) => {
            out.hybrid = Some(g.iter().any(|g| openssl::is_post_quantum_group(g)));
            out.groups.clone_from(g);
        }
        // What the defaults add to these methods is not in the file.
        Setting::KeyExchange(g) => out.groups.clone_from(g),
        Setting::NoHybrid => out.hybrid = Some(false),
        Setting::WithoutTls13(v) => {
            out.protocols = v.iter().map(|v| v.as_str().to_string()).collect();
            out.hybrid = Some(false);
        }
        Setting::Ciphers(_) | Setting::Signatures(_) | Setting::Removes => {}
    }
    out
}

fn base(c: &Candidate, context: Context, d: &Directive, rule: &str, line: &str) -> Finding {
    let mut f = catalog::expect(rule).finding(super::line_evidence(FileKind::Config, line));
    f.confidence = Confidence::High;
    f.detection = Detection::Parsed;
    f.file = Some(c.rel.clone());
    f.line = Some(d.line);
    f.context = Some(context);
    f
}

/// The findings a setting deserves (none when it enables nothing wrong).
/// A group list without a hybrid group is two findings, as the patterns
/// report it: the classical key exchange itself, and the setting that rules
/// out the hybrid one.
fn findings(
    c: &Candidate,
    context: Context,
    d: &Directive,
    s: &Setting,
    line: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    match s {
        Setting::Protocols(versions) => {
            if let Some(oldest) = versions.iter().copied().find(|v| v.is_legacy()) {
                let mut f = base(c, context, d, "tls-legacy-version", line);
                if let Some(r) = algorithms::lookup(catalog_name(oldest), Primitive::Protocol) {
                    r.apply(&mut f);
                }
                out.push(f);
            }
        }
        Setting::Groups(groups) => {
            let classical = groups.iter().find_map(|g| ssh::key_exchange(g));
            // The algorithm goes on the key exchange only, so the inventory
            // counts the line once.
            let mut kex = base(c, context, d, "ecdh-dh", line);
            if let Some(r) = classical {
                r.apply(&mut kex);
            }
            out.push(kex);
            out.push(base(c, context, d, "pqc-blocked-by-config", line));
        }
        Setting::Ciphers(weak) => {
            if let Some(first) = weak.first() {
                let mut f = base(c, context, d, "weak-cipher", line);
                if let Some(r) = algorithms::lookup(first, Primitive::Cipher) {
                    r.apply(&mut f);
                }
                out.push(f);
            }
        }
        Setting::KeyExchange(methods) => {
            if let Some(r) = methods.iter().find_map(|m| ssh::key_exchange(m)) {
                let mut f = base(c, context, d, "ecdh-dh", line);
                r.apply(&mut f);
                out.push(f);
            }
        }
        Setting::NoHybrid | Setting::WithoutTls13(_) => {
            out.push(base(c, context, d, "pqc-blocked-by-config", line));
        }
        Setting::Removes => {}
        Setting::Signatures(names) => {
            // One finding for the list, named after the algorithm that is
            // in the worst state today: DSA, then RSA, then the first.
            let known: Vec<_> = names.iter().filter_map(|n| ssh::signature(n)).collect();
            let worst = ["DSA", "RSA"]
                .iter()
                .find_map(|a| known.iter().find(|r| r.algorithm.name == *a))
                .or(known.first());
            if let Some(r) = worst {
                let mut f = base(c, context, d, "ecdsa-eddsa-dsa", line);
                r.apply(&mut f);
                out.push(f);
            }
        }
    }
    for f in &mut out {
        f.config = Some(setting(d, s));
    }
    out
}

/// A hybrid group list the adoption pattern did not name (a group spelled
/// in a way the pattern does not know).
fn adoption(
    c: &Candidate,
    context: Context,
    d: &Directive,
    s: &Setting,
    line: &str,
    groups: &[String],
) -> Finding {
    let mut f = base(c, context, d, "pqc-adoption", line);
    if let Some(r) = groups
        .iter()
        .filter(|g| openssl::is_post_quantum_group(g))
        .find_map(|g| algorithms::lookup_any(g))
    {
        r.apply(&mut f);
    }
    f.config = Some(setting(d, s));
    f
}

/// The catalog name of a legacy version.
fn catalog_name(v: Version) -> &'static str {
    match v {
        Version::Ssl2 => "SSL 2.0",
        Version::Ssl3 => "SSL 3.0",
        Version::Tls10 => "TLS 1.0",
        Version::Tls11 => "TLS 1.1",
        Version::Tls12 => "TLS 1.2",
        Version::Tls13 => "TLS 1.3",
    }
}

/// Split one line into words, honouring single and double quotes and
/// backslash escapes. With `hash_comments`, a `#` that starts a word starts
/// a comment. Quotes are removed.
pub(crate) fn words(line: &str, hash_comments: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch.is_whitespace() {
                    if in_word {
                        out.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                } else if ch == '#' && hash_comments && !in_word {
                    break;
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    in_word = true;
                } else if ch == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                    in_word = true;
                } else {
                    cur.push(ch);
                    in_word = true;
                }
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::walk;
    use std::path::PathBuf;

    fn run(rel: &str, text: &str) -> Vec<Finding> {
        let c = Candidate {
            path: PathBuf::from(rel),
            rel: rel.to_string(),
            kind: FileKind::Config,
            context: walk::path_context(rel),
            context_fixed: false,
        };
        let mut out = Vec::new();
        crate::scan::scan_text(&c, text, &mut out);
        out
    }

    fn summary(f: &[Finding]) -> Vec<(usize, &str, Detection)> {
        let mut v: Vec<_> = f
            .iter()
            .map(|f| (f.line.unwrap_or(0), f.rule.as_str(), f.detection))
            .collect();
        v.sort_by_key(|(l, r, d)| (*l, *r, d.as_str()));
        v
    }

    #[test]
    fn words_split_like_the_servers() {
        assert_eq!(
            words(r#"ssl_ciphers "HIGH:!aNULL" 'a b' c\ d # note"#, true),
            ["ssl_ciphers", "HIGH:!aNULL", "a b", "c d"]
        );
        assert_eq!(words("a#b c", true), ["a#b", "c"]);
        assert_eq!(words("a #b", false), ["a", "#b"]);
    }

    #[test]
    fn excluded_algorithms_are_not_uses() {
        let f = run(
            "nginx/nginx.conf",
            "http {\n    ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn nginx_settings_are_parsed() {
        let src = "http {\n    ssl_ecdh_curve X25519:prime256v1;\n    server {\n        listen 443 ssl;\n        server_name example.com www.example.com;\n        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n        ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;\n    }\n}\n";
        let f = run("conf/site.conf", src);
        assert_eq!(
            summary(&f),
            [
                (2, "ecdh-dh", Detection::Parsed),
                (2, "pqc-blocked-by-config", Detection::Parsed),
                // No TLS 1.3 on this server: no hybrid key exchange.
                (6, "pqc-blocked-by-config", Detection::Parsed),
                (6, "tls-legacy-version", Detection::Parsed),
                (7, "ecdh-dh", Detection::Pattern),
                (7, "weak-cipher", Detection::Parsed),
            ]
        );
        let kex = f
            .iter()
            .find(|f| f.rule == "ecdh-dh" && f.line == Some(2))
            .unwrap();
        assert_eq!(
            kex.asset.as_ref().unwrap().algorithm.as_deref(),
            Some("X25519")
        );
        let blocked = f
            .iter()
            .find(|f| f.rule == "pqc-blocked-by-config")
            .unwrap();
        let cfg = blocked.config.as_ref().unwrap();
        assert_eq!(cfg.software, "nginx");
        assert_eq!(cfg.directive, "ssl_ecdh_curve");
        assert_eq!(cfg.scope.as_deref(), Some("http"));
        assert_eq!(cfg.groups, ["X25519", "prime256v1"]);
        assert_eq!(cfg.hybrid, Some(false));
        assert_eq!(blocked.confidence, Confidence::High);
        let legacy = f.iter().find(|f| f.line == Some(6)).unwrap();
        let cfg = legacy.config.as_ref().unwrap();
        assert_eq!(cfg.scope.as_deref(), Some("server example.com"));
        assert_eq!(cfg.protocols, ["TLSv1.0", "TLSv1.1", "TLSv1.2"]);
        assert_eq!(
            legacy.asset.as_ref().unwrap().algorithm.as_deref(),
            Some("TLS 1.0")
        );
        let weak = f.iter().find(|f| f.rule == "weak-cipher").unwrap();
        assert_eq!(
            weak.asset.as_ref().unwrap().algorithm.as_deref(),
            Some("3DES")
        );
    }

    #[test]
    fn a_hybrid_group_list_is_adoption_with_the_setting() {
        let f = run(
            "nginx.conf",
            "ssl_conf_command Groups X25519MLKEM768:X25519:prime256v1;\n",
        );
        assert_eq!(summary(&f), [(1, "pqc-adoption", Detection::Parsed)]);
        let cfg = f[0].config.as_ref().unwrap();
        assert_eq!(cfg.hybrid, Some(true));
        assert_eq!(cfg.directive, "ssl_conf_command");
    }

    #[test]
    fn openssl_configuration() {
        let text = "\
[system_default_sect]
MinProtocol = TLSv1
CipherString = DEFAULT:!RC4:!3DES:@SECLEVEL=1
Groups = X25519:P-256
";
        let f = run("etc/ssl/openssl.cnf", text);
        assert_eq!(
            summary(&f),
            [
                (2, "tls-legacy-version", Detection::Parsed),
                (4, "ecdh-dh", Detection::Parsed),
                (4, "pqc-blocked-by-config", Detection::Parsed),
            ]
        );
        let cfg = f
            .iter()
            .find(|f| f.rule == "pqc-blocked-by-config")
            .and_then(|f| f.config.as_ref())
            .unwrap();
        assert_eq!(cfg.software, "openssl");
        assert_eq!(cfg.directive, "Groups");
        assert_eq!(cfg.scope.as_deref(), Some("system_default_sect"));
        assert_eq!(cfg.groups, ["X25519", "P-256"]);
        assert_eq!(cfg.hybrid, Some(false));
        // A hybrid group list is the adoption signal.
        let f = run(
            "etc/ssl/openssl.cnf",
            "[system_default_sect]\nGroups = X25519MLKEM768:X25519\n",
        );
        assert_eq!(summary(&f), [(2, "pqc-adoption", Detection::Parsed)]);
        // The same names in a file about something else, and in code.
        let f = run("app/settings.ini", "[access]\nGroups = admins:operators\n");
        assert_eq!(summary(&f), []);
        let c = Candidate {
            path: PathBuf::from("app/users.py"),
            rel: "app/users.py".into(),
            kind: FileKind::Code,
            context: walk::path_context("app/users.py"),
            context_fixed: false,
        };
        let mut f = Vec::new();
        crate::scan::scan_text(&c, "groups = load_groups(user)\n", &mut f);
        assert_eq!(summary(&f), []);
    }

    #[test]
    fn without_tls_1_3_there_is_no_hybrid_key_exchange() {
        let blocked = |rel: &str, text: &str| {
            let f = run(rel, text);
            f.iter()
                .filter(|f| f.rule == "pqc-blocked-by-config")
                .map(|f| {
                    let cfg = f.config.as_ref().unwrap();
                    assert_eq!(cfg.hybrid, Some(false), "{rel}");
                    (f.line.unwrap(), cfg.protocols.join(" "))
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            blocked("nginx.conf", "server {\n    ssl_protocols TLSv1.2;\n}\n"),
            [(2, "TLSv1.2".to_string())]
        );
        assert_eq!(
            blocked(
                "nginx.conf",
                "server {\n    ssl_protocols TLSv1.2 TLSv1.3;\n}\n"
            ),
            []
        );
        assert_eq!(
            blocked(
                "apache/ssl.conf",
                "SSLProtocol -all +TLSv1.2\nSSLProxyProtocol all -TLSv1.3\n"
            ),
            [
                (1, "TLSv1.2".to_string()),
                (2, "TLSv1.0 TLSv1.1 TLSv1.2".to_string())
            ]
        );
        assert_eq!(
            blocked("apache/ssl.conf", "SSLOpenSSLConfCmd MaxProtocol TLSv1.2\n"),
            [(1, String::new())]
        );
        assert_eq!(
            blocked(
                "haproxy.cfg",
                "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2\n\nfrontend web\n    bind :443 ssl crt /etc/site.pem no-tlsv13\n    bind :8443 ssl crt /etc/site.pem ssl-min-ver TLSv1.2\n"
            ),
            [(2, "TLSv1.2".to_string()), (5, String::new())]
        );
        assert_eq!(
            blocked(
                "etc/ssl/openssl.cnf",
                "[system_default_sect]\nMinProtocol = TLSv1.2\nMaxProtocol = TLSv1.2\n"
            ),
            [(3, "TLSv1.2".to_string())]
        );
        assert_eq!(
            blocked(
                "etc/ssl/openssl.cnf",
                "[system_default_sect]\nMinProtocol = TLSv1.2\n"
            ),
            []
        );
    }

    #[test]
    fn openssh_configuration() {
        let text = "\
Port 22
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256
HostKeyAlgorithms ssh-ed25519,ssh-rsa
PubkeyAcceptedAlgorithms -ssh-rsa,ssh-dss
Ciphers aes256-gcm@openssh.com,3des-cbc
# HostKeyAlgorithms ssh-dss

Match User backup
    KexAlgorithms +diffie-hellman-group14-sha256
    KexAlgorithms -diffie-hellman-group1-sha1,diffie-hellman-group14-sha1
";
        let f = run("etc/ssh/sshd_config", text);
        assert_eq!(
            summary(&f),
            [
                (2, "ecdh-dh", Detection::Parsed),
                (2, "pqc-blocked-by-config", Detection::Parsed),
                (3, "ecdsa-eddsa-dsa", Detection::Parsed),
                (5, "weak-cipher", Detection::Parsed),
                // Added to the defaults: in use, and the defaults stay.
                (9, "ecdh-dh", Detection::Parsed),
            ]
        );
        let algorithm = |line: usize, rule: &str| {
            f.iter()
                .find(|f| f.line == Some(line) && f.rule == rule)
                .and_then(|f| f.asset.as_ref())
                .and_then(|a| a.algorithm.clone())
        };
        assert_eq!(algorithm(2, "ecdh-dh").as_deref(), Some("X25519"));
        // The list is named after the algorithm in the worst state.
        assert_eq!(algorithm(3, "ecdsa-eddsa-dsa").as_deref(), Some("RSA"));
        assert_eq!(algorithm(9, "ecdh-dh").as_deref(), Some("DH"));
        let cfg = f
            .iter()
            .find(|f| f.line == Some(9))
            .and_then(|f| f.config.as_ref())
            .unwrap();
        assert_eq!(cfg.software, "openssh");
        assert_eq!(cfg.directive, "KexAlgorithms");
        assert_eq!(cfg.scope.as_deref(), Some("Match User backup"));
        assert_eq!(cfg.groups, ["diffie-hellman-group14-sha256"]);
        assert_eq!(cfg.hybrid, None);

        let text = "\
Host *
    KexAlgorithms mlkem768x25519-sha256,curve25519-sha256

Host old.example.com
    KexAlgorithms -sntrup761x25519*,mlkem768x25519*
";
        let f = run("home/.ssh/config.conf", text);
        assert_eq!(
            summary(&f),
            [
                (2, "pqc-adoption", Detection::Parsed),
                (5, "pqc-blocked-by-config", Detection::Parsed),
            ]
        );
        assert_eq!(f[0].config.as_ref().unwrap().hybrid, Some(true));
        let blocked = f.iter().find(|f| f.line == Some(5)).unwrap();
        let cfg = blocked.config.as_ref().unwrap();
        assert_eq!(cfg.scope.as_deref(), Some("Host old.example.com"));
        assert_eq!(cfg.hybrid, Some(false));
    }

    #[test]
    fn apache_and_haproxy_cases_the_patterns_got_wrong() {
        // `all` enables TLS 1.0 and 1.1; the pattern saw no version name.
        let f = run(
            "apache/ssl.conf",
            "SSLProtocol all -SSLv3\nSSLCipherSuite HIGH:!aNULL:!MD5:!RC4:!3DES\n",
        );
        assert_eq!(summary(&f), [(1, "tls-legacy-version", Detection::Parsed)]);
        assert_eq!(
            f[0].config.as_ref().unwrap().protocols,
            ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        // `no-tls-tickets` hid `ssl-min-ver TLSv1.0` from the pattern.
        let f = run(
            "haproxy/haproxy.cfg",
            "global\n    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets\n    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:!RC4\n",
        );
        assert_eq!(
            summary(&f),
            [
                (2, "tls-legacy-version", Detection::Parsed),
                (3, "ecdh-dh", Detection::Pattern),
            ]
        );
        let legacy = f.iter().find(|f| f.rule == "tls-legacy-version").unwrap();
        let cfg = legacy.config.as_ref().unwrap();
        assert_eq!(cfg.scope.as_deref(), Some("global"));
        assert_eq!(cfg.directive, "ssl-default-bind-options");
    }

    #[test]
    fn comments_of_a_server_configuration_are_not_uses() {
        let src = "# MD5 and RC4 are excluded below; was: ssl_protocols TLSv1;\n# password = \"q81JmVb20pLx7Rk4TsWz\"\nssl_ciphers HIGH:!aNULL:!MD5;\n";
        let f = run("nginx.conf", src);
        assert_eq!(summary(&f), [(2, "hardcoded-secret", Detection::Pattern)]);
        // A file that is not known to be a server configuration: `#`
        // starts a comment in every `.conf`, and what is set is still read.
        let f = run("notes.conf", "# MD5 is excluded\ndigest = MD5\n");
        assert_eq!(summary(&f), [(2, "weak-hash", Detection::Pattern)]);
    }

    #[test]
    fn apache_directive_names_in_any_case() {
        let f = run("httpd.conf", "sslprotocol all\n");
        assert_eq!(summary(&f), [(1, "tls-legacy-version", Detection::Parsed)]);
    }

    #[test]
    fn templated_values_are_left_to_the_patterns() {
        let f = run(
            "templates/nginx.conf",
            "ssl_protocols {{ nginx_protocols }} TLSv1;\nssl_ciphers \"{{ ciphers }}:RC4-SHA\";\n",
        );
        assert_eq!(
            summary(&f),
            [
                (1, "tls-legacy-version", Detection::Pattern),
                (2, "weak-cipher", Detection::Pattern),
            ]
        );
    }
}
