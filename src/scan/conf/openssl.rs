// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The OpenSSL syntax that nginx, Apache httpd and HAProxy pass through:
//! protocol version names, group lists, cipher strings and the `SSL_CONF`
//! commands (`Groups`, `MinProtocol`, `Protocol`, `CipherString`).

use super::Setting;

/// A protocol version, oldest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl Version {
    pub const ALL: [Version; 6] = [
        Self::Ssl2,
        Self::Ssl3,
        Self::Tls10,
        Self::Tls11,
        Self::Tls12,
        Self::Tls13,
    ];

    /// The name reports use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssl2 => "SSLv2",
            Self::Ssl3 => "SSLv3",
            Self::Tls10 => "TLSv1.0",
            Self::Tls11 => "TLSv1.1",
            Self::Tls12 => "TLSv1.2",
            Self::Tls13 => "TLSv1.3",
        }
    }

    /// SSL 2.0 and 3.0, TLS 1.0 and 1.1.
    pub fn is_legacy(self) -> bool {
        self < Self::Tls12
    }

    /// A version as nginx, Apache httpd, HAProxy and OpenSSL write it
    /// (`TLSv1` and `TLSv1.0` are the same), in any case.
    pub fn parse(s: &str) -> Option<Version> {
        Some(match s.to_ascii_lowercase().as_str() {
            "sslv2" => Self::Ssl2,
            "sslv3" => Self::Ssl3,
            "tlsv1" | "tlsv1.0" => Self::Tls10,
            "tlsv1.1" => Self::Tls11,
            "tlsv1.2" => Self::Tls12,
            "tlsv1.3" => Self::Tls13,
            _ => return None,
        })
    }

    /// Every version from `min` to `max`, both included.
    pub fn range(min: Version, max: Version) -> Vec<Version> {
        Self::ALL
            .into_iter()
            .filter(|v| *v >= min && *v <= max)
            .collect()
    }
}

/// A value written with a template or variable syntax (Jinja, ERB, shell,
/// Helm, HAProxy environment variables): its real value is not in the file.
pub fn is_templated(s: &str) -> bool {
    ["{{", "{%", "${", "<%", "%{", "$("]
        .iter()
        .any(|m| s.contains(m))
}

/// The groups of an OpenSSL group or curve list (`X25519MLKEM768:X25519`),
/// with the OpenSSL 3.5 syntax: `/` between tuples, and before a name any
/// of `*` (key share), `?` (ignore if unknown) and `-` (remove it from the
/// groups listed so far). Names are case-insensitive. `None` when the list
/// does not decide the groups: it keeps the library's `DEFAULT`, or leaves
/// nothing.
pub fn groups(list: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for item in list.split([':', '/', ',']) {
        let item = item.trim();
        let name = item.trim_start_matches(['*', '?', '-']);
        let remove = item[..item.len() - name.len()].contains('-');
        if name.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("default") {
            return None;
        }
        out.retain(|g| !g.eq_ignore_ascii_case(name));
        if !remove {
            out.push(name.to_string());
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A post-quantum or hybrid key-exchange group (ML-KEM, and the
/// pre-standard Kyber, NTRU Prime, FrodoKEM and HQC names).
pub fn is_post_quantum_group(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace(['-', '_'], "");
    ["mlkem", "kyber", "sntrup", "frodo", "hqc"]
        .iter()
        .any(|m| n.contains(m))
}

/// The broken ciphers an OpenSSL cipher string turns on, by catalog name
/// (`RC4`, `3DES`, `DES`, `RC2`), in the order written. Entries that remove
/// ciphers (`!RC4`, `-3DES`) or reorder them (`+RC4`) turn nothing on.
/// Aliases whose content depends on the OpenSSL version (`HIGH`, `MEDIUM`,
/// `DEFAULT`, `ALL`) are not expanded.
pub fn weak_ciphers(spec: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for entry in spec.split(|c: char| c == ':' || c == ',' || c.is_whitespace()) {
        if entry.is_empty() || entry.starts_with(['!', '-', '+', '@']) {
            continue;
        }
        for part in entry.split('+') {
            if let Some(w) = weak_cipher(part)
                && !out.contains(&w)
            {
                out.push(w);
            }
        }
    }
    out
}

/// The broken cipher of one suite name or alias (`ECDHE-RSA-DES-CBC3-SHA`,
/// `RC4-MD5`, `3DES`, `DES`).
fn weak_cipher(part: &str) -> Option<&'static str> {
    let segs: Vec<String> = part.split('-').map(|s| s.to_ascii_uppercase()).collect();
    let has = |s: &str| segs.iter().any(|x| x == s);
    if has("RC4") {
        Some("RC4")
    } else if has("RC2") {
        Some("RC2")
    } else if has("3DES") || has("CBC3") || has("EDE3") {
        Some("3DES")
    } else if has("DES") || has("DES40") {
        Some("DES")
    } else {
        None
    }
}

/// An `SSL_CONF` command (`ssl_conf_command` in nginx, `SSLOpenSSLConfCmd`
/// in Apache httpd, the `openssl.cnf` system default section); names are
/// case-insensitive, as in configuration files. `None` when the command is
/// not about protocols, groups or ciphers, or its value does not decide
/// them.
pub fn conf_command(name: &str, value: &str) -> Option<Setting> {
    match name.to_ascii_lowercase().as_str() {
        "groups" | "curves" => groups(value).map(Setting::Groups),
        "minprotocol" => {
            let min = Version::parse(value.trim())?;
            Some(Setting::Protocols(Version::range(min, Version::Tls13)))
        }
        // A maximum below TLS 1.3; the minimum is another command's.
        "maxprotocol" => (Version::parse(value.trim())? < Version::Tls13)
            .then(|| Setting::WithoutTls13(Vec::new())),
        "protocol" => protocol_list(value).map(Setting::Protocols),
        "cipherstring" => Some(Setting::Ciphers(weak_ciphers(value))),
        _ => None,
    }
}

/// The OpenSSL `Protocol` command (`ALL,-SSLv3`, `-ALL,TLSv1.2`): versions
/// to enable, or with `-` to disable, starting from the library's set. It
/// decides the versions only when it starts from `ALL` or `-ALL`. `ALL` is
/// counted as TLS 1.0 to 1.3: SSL 3.0 only exists in builds that enable it.
fn protocol_list(value: &str) -> Option<Vec<Version>> {
    let items: Vec<&str> = value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let first = items.first()?;
    if !first.eq_ignore_ascii_case("all") && !first.eq_ignore_ascii_case("-all") {
        return None;
    }
    let mut set: Vec<Version> = Vec::new();
    for item in items {
        let (remove, name) = match item.strip_prefix('-') {
            Some(n) => (true, n),
            None => (false, item.strip_prefix('+').unwrap_or(item)),
        };
        if name.eq_ignore_ascii_case("all") {
            if remove {
                set.clear();
            } else {
                set = Version::range(Version::Tls10, Version::Tls13);
            }
            continue;
        }
        let v = Version::parse(name)?;
        set.retain(|x| *x != v);
        if !remove {
            set.push(v);
        }
    }
    set.sort();
    Some(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(Version::parse("TLSv1"), Some(Version::Tls10));
        assert_eq!(Version::parse("tlsv1.0"), Some(Version::Tls10));
        assert_eq!(Version::parse("TLSv1.3"), Some(Version::Tls13));
        assert_eq!(Version::parse("TLS1.2"), None);
        assert_eq!(
            Version::range(Version::Tls11, Version::Tls13),
            [Version::Tls11, Version::Tls12, Version::Tls13]
        );
        assert!(Version::Ssl3.is_legacy() && !Version::Tls12.is_legacy());
    }

    #[test]
    fn group_lists() {
        assert_eq!(
            groups("X25519:prime256v1").unwrap(),
            ["X25519", "prime256v1"]
        );
        assert_eq!(
            groups("*X25519MLKEM768 / *X25519:?P-256:-secp384r1").unwrap(),
            ["X25519MLKEM768", "X25519", "P-256"]
        );
        // `-` removes a group listed before it; it can come back later.
        assert_eq!(
            groups("X25519MLKEM768:X25519:-x25519mlkem768").unwrap(),
            ["X25519"]
        );
        assert_eq!(groups("X25519:?-X25519:*X25519").unwrap(), ["X25519"]);
        assert_eq!(groups("X25519:-X25519"), None);
        assert_eq!(groups("DEFAULT:-X448"), None);
        assert_eq!(groups(""), None);
        assert!(is_post_quantum_group("X25519MLKEM768"));
        assert!(is_post_quantum_group("SecP384r1MLKEM1024"));
        assert!(is_post_quantum_group("X25519Kyber768Draft00"));
        assert!(!is_post_quantum_group("x25519"));
    }

    #[test]
    fn cipher_strings() {
        assert!(weak_ciphers("HIGH:!aNULL:!MD5:!RC4:!3DES").is_empty());
        assert!(weak_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE+AESGCM").is_empty());
        assert!(weak_ciphers("DEFAULT:-DES:+RC4").is_empty());
        assert_eq!(
            weak_ciphers("ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA"),
            ["3DES", "RC4"]
        );
        assert_eq!(weak_ciphers("EXP-RC2-CBC-MD5"), ["RC2"]);
        assert_eq!(weak_ciphers("kRSA+DES"), ["DES"]);
        assert_eq!(weak_ciphers("ECDHE-RSA-DES-CBC3-SHA"), ["3DES"]);
        assert_eq!(weak_ciphers("HIGH, 3DES"), ["3DES"]);
    }

    #[test]
    fn conf_commands() {
        assert_eq!(
            conf_command("Groups", "X25519:P-256"),
            Some(Setting::Groups(vec!["X25519".into(), "P-256".into()]))
        );
        assert_eq!(
            conf_command("MinProtocol", "TLSv1"),
            Some(Setting::Protocols(Version::range(
                Version::Tls10,
                Version::Tls13
            )))
        );
        assert_eq!(
            conf_command("Protocol", "-ALL, TLSv1.2"),
            Some(Setting::Protocols(vec![Version::Tls12]))
        );
        assert_eq!(
            conf_command("Protocol", "-ALL,+TLSv1.1,TLSv1.2"),
            Some(Setting::Protocols(vec![Version::Tls11, Version::Tls12]))
        );
        assert_eq!(
            conf_command("protocol", "ALL,-SSLv3,-TLSv1"),
            Some(Setting::Protocols(vec![
                Version::Tls11,
                Version::Tls12,
                Version::Tls13
            ]))
        );
        // Edits of the library default decide nothing.
        assert_eq!(conf_command("Protocol", "-SSLv3"), None);
        assert_eq!(conf_command("MinProtocol", "None"), None);
        // Not a group list for TLS 1.3 in current OpenSSL.
        assert_eq!(conf_command("ECDHParameters", "prime256v1"), None);
        assert_eq!(
            conf_command("CipherString", "DEFAULT:RC4"),
            Some(Setting::Ciphers(vec!["RC4"]))
        );
        assert_eq!(conf_command("Options", "-SessionTicket"), None);
    }
}
