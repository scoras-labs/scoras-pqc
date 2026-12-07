// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! HAProxy: one keyword per line inside sections (`global`, `defaults`,
//! `frontend`, `backend`, `listen`), `#` starts a comment, values may be
//! quoted. Read: the `global` defaults (`ssl-default-bind-*`,
//! `ssl-default-server-*`) and the TLS options of `bind`, `server` and
//! `default-server` lines (`ssl-min-ver`, `ssl-max-ver`, `force-*`, `no-*`,
//! `ciphers`, `curves`). `ecdhe` (one curve for ephemeral ECDH) is left to
//! the patterns: whether it limits TLS 1.3 groups depends on the build.

use super::openssl::{self, Version, is_templated};
use super::{Directive, Setting, Software, words};

/// Section keywords: a line starting with one opens a section.
const SECTIONS: &[&str] = &[
    "global",
    "defaults",
    "frontend",
    "backend",
    "listen",
    "peers",
    "resolvers",
    "userlist",
    "mailers",
    "program",
    "http-errors",
    "ring",
    "cache",
    "crt-store",
    "log-forward",
    "traces",
];

/// The version a `force-*` or `no-*` option names (`tlsv10`).
fn short_version(s: &str) -> Option<Version> {
    Some(match s {
        "sslv3" => Version::Ssl3,
        "tlsv10" => Version::Tls10,
        "tlsv11" => Version::Tls11,
        "tlsv12" => Version::Tls12,
        "tlsv13" => Version::Tls13,
        _ => return None,
    })
}

/// The settings in a list of TLS options (a `bind` or `server` line, or
/// `ssl-default-*-options`).
fn options(opts: &[String]) -> Vec<Setting> {
    let mut out = Vec::new();
    let value = |key: &str| {
        opts.iter()
            .position(|o| o == key)
            .and_then(|i| opts.get(i + 1))
    };
    // Versions: `force-*` keeps only the versions it names; otherwise
    // `ssl-min-ver` (the default minimum is TLS 1.2) to `ssl-max-ver`,
    // without the `no-*` ones. Only a stated minimum decides the set.
    let forced: Vec<Version> = opts
        .iter()
        .filter_map(|o| o.strip_prefix("force-").and_then(short_version))
        .collect();
    let versions = if !forced.is_empty() {
        Some(forced)
    } else {
        value("ssl-min-ver")
            .and_then(|m| Version::parse(m))
            .and_then(|min| {
                let max = match value("ssl-max-ver") {
                    Some(m) => Version::parse(m)?,
                    None => Version::Tls13,
                };
                let off: Vec<Version> = opts
                    .iter()
                    .filter_map(|o| o.strip_prefix("no-").and_then(short_version))
                    .collect();
                let set: Vec<Version> = Version::range(min, max)
                    .into_iter()
                    .filter(|v| !off.contains(v))
                    .collect();
                (!set.is_empty()).then_some(set)
            })
    };
    match versions {
        Some(mut v) => {
            v.sort();
            v.dedup();
            out.push(Setting::Protocols(v));
        }
        // No stated minimum: the versions are not decided here, but a
        // maximum below TLS 1.3, or `no-tlsv13`, still leaves it out.
        None => {
            let capped = value("ssl-max-ver")
                .and_then(|m| Version::parse(m))
                .is_some_and(|max| max < Version::Tls13);
            if capped || opts.iter().any(|o| o == "no-tlsv13") {
                out.push(Setting::WithoutTls13(Vec::new()));
            }
        }
    }
    if let Some(c) = value("ciphers") {
        out.push(Setting::Ciphers(openssl::weak_ciphers(c)));
    }
    if let Some(g) = value("curves").and_then(|c| openssl::groups(c)) {
        out.push(Setting::Groups(g));
    }
    out
}

/// The TLS directives of an HAProxy file.
pub fn directives(text: &str) -> Vec<Directive> {
    let mut out = Vec::new();
    // `bind` and `server` lines exist in other formats too; their options
    // are read only in a file with HAProxy sections.
    let mut sectioned = false;
    let mut section: Option<String> = None;
    for (n, raw) in text.lines().enumerate() {
        let w = words(raw, true);
        let Some(first) = w.first() else {
            continue;
        };
        if SECTIONS.contains(&first.as_str()) && !raw.starts_with([' ', '\t']) {
            sectioned = true;
            section = Some(w.join(" "));
            continue;
        }
        let args = &w[1..];
        if args.iter().any(|a| is_templated(a)) {
            continue;
        }
        let settings = match first.as_str() {
            "ssl-default-bind-options" | "ssl-default-server-options" => options(args),
            "ssl-default-bind-ciphers" | "ssl-default-server-ciphers" => match args.first() {
                Some(c) => vec![Setting::Ciphers(openssl::weak_ciphers(c))],
                None => Vec::new(),
            },
            "ssl-default-bind-curves" | "ssl-default-server-curves" => args
                .first()
                .and_then(|c| openssl::groups(c))
                .map(Setting::Groups)
                .into_iter()
                .collect(),
            "bind" | "server" | "default-server" if sectioned => options(args),
            _ => Vec::new(),
        };
        if !settings.is_empty() {
            out.push(Directive {
                software: Software::Haproxy,
                line: n + 1,
                end_line: n + 1,
                name: first.clone(),
                scope: section.clone(),
                settings,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(s: &str) -> Vec<Setting> {
        options(&s.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn version_options() {
        assert_eq!(
            opts("ssl-min-ver TLSv1.0 no-tls-tickets"),
            [Setting::Protocols(Version::range(
                Version::Tls10,
                Version::Tls13
            ))]
        );
        assert_eq!(
            opts("ssl-min-ver TLSv1.0 ssl-max-ver TLSv1.2 no-tlsv11"),
            [Setting::Protocols(vec![Version::Tls10, Version::Tls12])]
        );
        assert_eq!(
            opts("ssl force-tlsv10"),
            [Setting::Protocols(vec![Version::Tls10])]
        );
        // Without a stated minimum, the default (TLS 1.2) applies: nothing
        // to decide from the file.
        assert!(opts("ssl no-tlsv10 no-tlsv11").is_empty());
        assert!(opts("ssl-max-ver TLSv1.3").is_empty());
    }

    #[test]
    fn sections_bind_and_server_lines() {
        let src = "global\n    ssl-default-bind-curves X25519:P-256\n    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256\n\nfrontend web\n    bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.1 ciphers RC4-SHA:AES128-SHA curves X25519MLKEM768:X25519\n\nbackend app\n    server s1 192.0.2.10:443 ssl verify required curves P-256 # pinned\n";
        let d = directives(src);
        assert_eq!(d.len(), 3, "{d:?}");
        assert_eq!(d[0].scope.as_deref(), Some("global"));
        assert_eq!(
            d[0].settings,
            [Setting::Groups(vec!["X25519".into(), "P-256".into()])]
        );
        assert_eq!(d[1].name, "bind");
        assert_eq!(d[1].scope.as_deref(), Some("frontend web"));
        assert_eq!(
            d[1].settings,
            [
                Setting::Protocols(Version::range(Version::Tls11, Version::Tls13)),
                Setting::Ciphers(vec!["RC4"]),
                Setting::Groups(vec!["X25519MLKEM768".into(), "X25519".into()]),
            ]
        );
        assert_eq!(d[2].scope.as_deref(), Some("backend app"));
        assert_eq!(d[2].settings, [Setting::Groups(vec!["P-256".into()])]);
        assert!(
            directives("backend b\n    server s 192.0.2.1:443 ssl ecdhe prime256v1\n").is_empty()
        );
    }

    #[test]
    fn bind_lines_elsewhere_are_not_read() {
        // A Redis or nginx `bind`/`server` line, no HAProxy section.
        assert!(directives("bind 127.0.0.1 ssl-min-ver TLSv1.0\n").is_empty());
        assert!(directives("server backend.example.com:443 ciphers RC4-SHA;\n").is_empty());
    }
}
