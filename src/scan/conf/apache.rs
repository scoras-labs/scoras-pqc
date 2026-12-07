// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Apache httpd (mod_ssl): one directive per line, `\` at the end of a line
//! continues it, `#` starts a comment only at the start of a line,
//! containers are `<VirtualHost ...>` ... `</VirtualHost>`, and directive
//! names are case-insensitive. Read: `SSLProtocol`, `SSLProxyProtocol`,
//! `SSLCipherSuite`, `SSLProxyCipherSuite` and `SSLOpenSSLConfCmd`.

use super::openssl::{self, Version, is_templated};
use super::{Directive, Setting, Software, words};

/// One logical line: its words and the physical lines it spans.
struct Logical {
    words: Vec<String>,
    line: usize,
    end_line: usize,
}

fn logical_lines(text: &str) -> Vec<Logical> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start = 0;
    for (n, raw) in text.lines().enumerate() {
        let line_no = n + 1;
        if buf.is_empty() {
            start = line_no;
            if raw.trim_start().starts_with('#') {
                continue;
            }
        }
        match raw.trim_end().strip_suffix('\\') {
            Some(head) => {
                buf.push_str(head);
                buf.push(' ');
            }
            None => {
                buf.push_str(raw);
                let w = words(&std::mem::take(&mut buf), false);
                if !w.is_empty() {
                    out.push(Logical {
                        words: w,
                        line: start,
                        end_line: line_no,
                    });
                }
            }
        }
    }
    out
}

/// The protocols an `SSLProtocol` value leaves enabled. A name with `+` is
/// added, with `-` removed, and without a prefix it replaces the set (as
/// mod_ssl parses it). `all` is TLS 1.0 to 1.3; it adds SSL 3.0 only in
/// OpenSSL builds that still have it, which current builds leave out, so it
/// is not counted.
fn protocols(args: &[String]) -> Option<Vec<Version>> {
    let all = Version::range(Version::Tls10, Version::Tls13);
    let mut set: Vec<Version> = Vec::new();
    for w in args {
        let (action, name) = match w.chars().next() {
            Some(c @ ('+' | '-')) => (Some(c), &w[1..]),
            _ => (None, w.as_str()),
        };
        let these = if name.eq_ignore_ascii_case("all") {
            all.clone()
        } else {
            vec![Version::parse(name)?]
        };
        match action {
            Some('-') => set.retain(|v| !these.contains(v)),
            Some(_) => set.extend(these),
            None => set = these,
        }
    }
    set.sort();
    set.dedup();
    (!set.is_empty()).then_some(set)
}

/// The TLS directives of an Apache httpd file.
pub fn directives(text: &str) -> Vec<Directive> {
    let lower = text.to_ascii_lowercase();
    if !lower.contains("sslprotocol")
        && !lower.contains("sslciphersuite")
        && !lower.contains("sslproxy")
        && !lower.contains("sslopensslconfcmd")
    {
        return Vec::new();
    }
    let lines = logical_lines(text);
    // Virtual hosts: header, server name, and line span.
    struct Host {
        label: String,
        from: usize,
        to: usize,
    }
    let mut hosts: Vec<Host> = Vec::new();
    let mut open: Vec<(usize, String, Option<String>)> = Vec::new();
    for l in &lines {
        let first = l.words[0].to_ascii_lowercase();
        if let Some(rest) = first.strip_prefix('<') {
            if let Some(name) = rest.strip_prefix('/') {
                if name.trim_end_matches('>') == "virtualhost"
                    && let Some((from, addr, server)) = open.pop()
                {
                    let label = match server {
                        Some(s) => format!("VirtualHost {addr} ({s})"),
                        None => format!("VirtualHost {addr}"),
                    };
                    hosts.push(Host {
                        label,
                        from,
                        to: l.line,
                    });
                }
            } else if rest.trim_end_matches('>') == "virtualhost" {
                let addr = l.words[1..].join(" ");
                open.push((l.line, addr.trim_end_matches('>').trim().to_string(), None));
            }
        } else if first == "servername"
            && let Some(top) = open.last_mut()
            && top.2.is_none()
        {
            top.2 = l.words.get(1).cloned();
        }
    }
    let scope = |line: usize| {
        hosts
            .iter()
            .filter(|h| h.from <= line && line <= h.to)
            .min_by_key(|h| h.to - h.from)
            .map(|h| h.label.clone())
    };
    lines
        .iter()
        .filter_map(|l| {
            let name = l.words[0].as_str();
            let args = &l.words[1..];
            if args.is_empty() || args.iter().any(|a| is_templated(a)) {
                return None;
            }
            let setting = match name.to_ascii_lowercase().as_str() {
                "sslprotocol" | "sslproxyprotocol" => Setting::Protocols(protocols(args)?),
                "sslciphersuite" | "sslproxyciphersuite" => {
                    // An optional first argument names the protocol: `SSL`
                    // (up to TLS 1.2) or `TLSv1.3`, whose suites are all
                    // AEAD.
                    let spec = match args {
                        [p, spec] if p.eq_ignore_ascii_case("ssl") => spec,
                        [p, _] if p.eq_ignore_ascii_case("tlsv1.3") => return None,
                        [spec] => spec,
                        _ => return None,
                    };
                    Setting::Ciphers(openssl::weak_ciphers(spec))
                }
                "sslopensslconfcmd" => openssl::conf_command(&args[0], &args[1..].join(" "))?,
                _ => return None,
            };
            Some(Directive {
                software: Software::Apache,
                line: l.line,
                end_line: l.end_line,
                name: name.to_string(),
                scope: scope(l.line),
                settings: vec![setting],
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protos(s: &str) -> Option<Vec<&'static str>> {
        let args: Vec<String> = s.split_whitespace().map(String::from).collect();
        protocols(&args).map(|v| v.iter().map(|v| v.as_str()).collect())
    }

    #[test]
    fn protocol_values_as_mod_ssl_parses_them() {
        assert_eq!(
            protos("all -SSLv3").unwrap(),
            ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(
            protos("all -SSLv3 -TLSv1 -TLSv1.1").unwrap(),
            ["TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(protos("-all +TLSv1.2").unwrap(), ["TLSv1.2"]);
        // Without a prefix, each name replaces the set.
        assert_eq!(protos("TLSv1.2 TLSv1.3").unwrap(), ["TLSv1.3"]);
        assert_eq!(protos("tlsv1 +TLSV1.1").unwrap(), ["TLSv1.0", "TLSv1.1"]);
        assert_eq!(protos("+SSLv3").unwrap(), ["SSLv3"]);
        assert_eq!(protos("TLSv1.4"), None);
        assert_eq!(protos("-all"), None);
    }

    #[test]
    fn directives_containers_and_continuations() {
        let src = "# SSLProtocol all\nSSLProtocol -all +TLSv1.2\n<VirtualHost *:443>\n    ServerName example.org\n    SSLProtocol all \\\n        -SSLv3\n    SSLCipherSuite SSL ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA\n    SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n    sslopensslconfcmd Curves X25519:secp384r1\n</VirtualHost>\n";
        let d = directives(src);
        assert_eq!(d.len(), 4, "{d:?}");
        assert_eq!(d[0].scope, None);
        assert_eq!((d[1].line, d[1].end_line), (5, 6));
        assert_eq!(
            d[1].scope.as_deref(),
            Some("VirtualHost *:443 (example.org)")
        );
        assert_eq!(d[2].settings, [Setting::Ciphers(vec!["RC4"])]);
        assert_eq!(d[3].name, "sslopensslconfcmd");
        assert_eq!(
            d[3].settings,
            [Setting::Groups(vec!["X25519".into(), "secp384r1".into()])]
        );
    }

    #[test]
    fn nothing_without_mod_ssl_directives() {
        assert!(directives("ServerName example.org\nListen 443\n").is_empty());
        assert!(directives("SSLProtocol ${PROTOCOLS}\n").is_empty());
    }
}
