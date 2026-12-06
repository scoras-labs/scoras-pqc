// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! Probe targets: parsing `HOST`, `HOST:PORT`, `[IPv6]:PORT` and URLs, and
//! loading a `host,category[,port]` CSV.

use std::path::Path;

/// One endpoint to probe.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub category: String,
    pub host: String,
    pub port: u16,
}

/// Category used when none is given.
pub const DEFAULT_CATEGORY: &str = "default";

/// Parse one target. Accepts `example.com`, `example.com:8443`,
/// `[2001:db8::1]:443`, a bare IPv6 address, or a URL such as
/// `https://example.com/path` (scheme and path are dropped).
pub fn parse_target(input: &str, default_port: u16, category: &str) -> Result<Target, String> {
    let mut s = input.trim();
    for scheme in ["https://", "http://", "tls://"] {
        if s.len() >= scheme.len() && s[..scheme.len()].eq_ignore_ascii_case(scheme) {
            s = &s[scheme.len()..];
        }
    }
    if let Some(i) = s.find(['/', '?', '#']) {
        s = &s[..i];
    }
    if s.is_empty() {
        return Err(format!("empty host in `{input}`"));
    }
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("unclosed `[` in `{input}`"))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => parse_port(p, input)?,
            None if after.is_empty() => default_port,
            None => return Err(format!("unexpected text after `]` in `{input}`")),
        };
        (host.to_string(), port)
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').expect("one colon");
        (h.to_string(), parse_port(p, input)?)
    } else {
        (s.to_string(), default_port)
    };
    let valid = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if !valid {
        return Err(format!("invalid host `{host}` in `{input}`"));
    }
    Ok(Target {
        category: if category.is_empty() {
            DEFAULT_CATEGORY.to_string()
        } else {
            category.to_string()
        },
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn parse_port(p: &str, input: &str) -> Result<u16, String> {
    match p.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("invalid port `{p}` in `{input}`")),
        Ok(n) => Ok(n),
    }
}

/// Load targets from a CSV with columns `host,category[,port]`. A header row
/// starting with `host` is optional; lines starting with `#` are comments.
/// Invalid lines are skipped and reported in the returned warnings.
pub fn load_csv(path: &Path, default_port: u16) -> Result<(Vec<Target>, Vec<String>), String> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .trim(csv::Trim::All)
        .comment(Some(b'#'))
        .from_path(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut targets = Vec::new();
    let mut warnings = Vec::new();
    for (i, rec) in rdr.records().enumerate() {
        let line = i + 1;
        let rec = match rec {
            Ok(r) => r,
            Err(e) => {
                warnings.push(format!("line {line}: skipped ({e})"));
                continue;
            }
        };
        let host = rec.get(0).unwrap_or("");
        if host.is_empty() {
            continue;
        }
        if i == 0 && host.eq_ignore_ascii_case("host") {
            continue;
        }
        let category = rec.get(1).unwrap_or("");
        let port = match rec.get(2).filter(|p| !p.is_empty()) {
            Some(p) => match parse_port(p, host) {
                Ok(n) => n,
                Err(e) => {
                    warnings.push(format!("line {line}: skipped ({e})"));
                    continue;
                }
            },
            None => default_port,
        };
        match parse_target(host, port, category) {
            Ok(t) => targets.push(t),
            Err(e) => warnings.push(format!("line {line}: skipped ({e})")),
        }
    }
    Ok((targets, warnings))
}

/// Remove duplicate targets, keeping the first occurrence.
pub fn dedupe(targets: Vec<Target>) -> Vec<Target> {
    let mut seen = std::collections::HashSet::new();
    targets
        .into_iter()
        .filter(|t| seen.insert(t.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Result<Target, String> {
        parse_target(s, 443, "")
    }

    #[test]
    fn forms() {
        assert_eq!(t("example.com").unwrap().port, 443);
        assert_eq!(t("Example.COM:8443").unwrap().host, "example.com");
        assert_eq!(t("example.com:8443").unwrap().port, 8443);
        assert_eq!(t("https://example.com/a/b?c").unwrap().host, "example.com");
        assert_eq!(t("[2001:db8::1]:8443").unwrap().host, "2001:db8::1");
        assert_eq!(t("[2001:db8::1]:8443").unwrap().port, 8443);
        assert_eq!(t("2001:db8::1").unwrap().port, 443);
        assert_eq!(t("127.0.0.1").unwrap().category, DEFAULT_CATEGORY);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(t("").is_err());
        assert!(t("exa mple.com").is_err());
        assert!(t("example.com:0").is_err());
        assert!(t("example.com:99999").is_err());
        assert!(t("[::1").is_err());
    }

    #[test]
    fn csv_loading() {
        let dir = std::env::temp_dir().join(format!("scoras-pqc-csv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("hosts.csv");
        std::fs::write(
            &p,
            "host,category,port\n# comment\nexample.com,web\nexample.org,web,8443\n\nbad host,web\nexample.net,api,notaport\n",
        )
        .unwrap();
        let (targets, warnings) = load_csv(&p, 443).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[1].port, 8443);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn csv_without_header() {
        let dir = std::env::temp_dir().join(format!("scoras-pqc-csv2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("hosts.csv");
        std::fs::write(&p, "example.com,web\n").unwrap();
        let (targets, _) = load_csv(&p, 443).unwrap();
        assert_eq!(targets.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dedupe_keeps_order() {
        let a = t("a.example").unwrap();
        let b = t("b.example").unwrap();
        let out = dedupe(vec![a.clone(), b.clone(), a.clone()]);
        assert_eq!(out, vec![a, b]);
    }
}
