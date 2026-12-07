// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The OpenSSL configuration file (`openssl.cnf`): `name = value` lines in
//! `[ sections ]`, `#` starts a comment, `\` at the end of a line continues
//! it, and `$name` or `${name}` in a value is replaced by another value of
//! the file. Read: the `SSL_CONF` commands that set protocol versions,
//! key-exchange groups and cipher strings (`MinProtocol`, `Protocol`,
//! `Groups`, `Curves`, `CipherString`), as the section named by
//! `system_default` holds them.
//!
//! `Groups` and `Curves` are common names in other `name = value` files,
//! so a group list counts only when it names at least one group the
//! algorithm catalog knows.

use crate::algorithms;
use crate::model::Primitive;

use super::openssl::{self, is_templated};
use super::{Directive, Setting, Software};

/// The line without its comment: `#` outside quotes, to the end.
fn without_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, ch) {
            (_, '\\') => escaped = true,
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '#') => return &line[..i],
            _ => {}
        }
    }
    line
}

/// A value without the quotes around it.
fn unquoted(value: &str) -> &str {
    let v = value.trim();
    for q in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    v
}

fn known_group(name: &str) -> bool {
    openssl::is_post_quantum_group(name)
        || algorithms::lookup(name, Primitive::KeyEstablishment).is_some()
}

/// The TLS settings of an OpenSSL configuration file.
pub fn directives(text: &str) -> Vec<Directive> {
    let mut out = Vec::new();
    let mut section: Option<String> = None;
    let mut lines = text.lines().enumerate();
    while let Some((n, raw)) = lines.next() {
        let mut line = without_comment(raw).trim_end().to_string();
        let mut end = n;
        while line.ends_with('\\') {
            line.pop();
            let Some((m, more)) = lines.next() else {
                break;
            };
            line.push_str(without_comment(more).trim());
            end = m;
        }
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = Some(name.trim().to_string());
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let (name, value) = (name.trim(), unquoted(value));
        if value.contains('$') || is_templated(value) {
            continue;
        }
        let Some(setting) = openssl::conf_command(name, value) else {
            continue;
        };
        if let Setting::Groups(groups) = &setting
            && !groups.iter().any(|g| known_group(g))
        {
            continue;
        }
        out.push(Directive {
            software: Software::Openssl,
            line: n + 1,
            end_line: end + 1,
            name: name.to_string(),
            scope: section.clone(),
            settings: vec![setting],
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::openssl::Version;
    use super::*;

    fn one(text: &str) -> Directive {
        let d = directives(text);
        assert_eq!(d.len(), 1, "{text}: {d:?}");
        d.into_iter().next().unwrap()
    }

    #[test]
    fn the_system_default_section() {
        let text = "\
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[ system_default_sect ]
MinProtocol = TLSv1.2   # the oldest version accepted
CipherString = DEFAULT:!RC4:@SECLEVEL=2
Groups = X25519MLKEM768:X25519:P-256
";
        let d = directives(text);
        assert_eq!(
            d.iter()
                .map(|d| (d.line, d.name.as_str(), d.scope.as_deref()))
                .collect::<Vec<_>>(),
            [
                (10, "MinProtocol", Some("system_default_sect")),
                (11, "CipherString", Some("system_default_sect")),
                (12, "Groups", Some("system_default_sect")),
            ]
        );
        assert_eq!(
            d[0].settings,
            [Setting::Protocols(vec![Version::Tls12, Version::Tls13])]
        );
        assert_eq!(d[1].settings, [Setting::Ciphers(Vec::new())]);
        assert_eq!(
            d[2].settings,
            [Setting::Groups(vec![
                "X25519MLKEM768".into(),
                "X25519".into(),
                "P-256".into()
            ])]
        );
    }

    #[test]
    fn values() {
        // Names are case-insensitive; quotes and spaces are not the value.
        let d = one("[tls]\ncurves = \"prime256v1:secp384r1\"\n");
        assert_eq!(
            d.settings,
            [Setting::Groups(vec![
                "prime256v1".into(),
                "secp384r1".into()
            ])]
        );
        // A line can continue on the next.
        let d = one("[tls]\nCipherString = ECDHE-RSA-AES128-GCM-SHA256:\\\n    DES-CBC3-SHA\n");
        assert_eq!((d.line, d.end_line), (2, 3));
        assert_eq!(d.settings, [Setting::Ciphers(vec!["3DES"])]);
        // The oldest version the library may accept.
        let d = one("MinProtocol = TLSv1\n");
        assert_eq!(d.scope, None);
        assert_eq!(
            d.settings,
            [Setting::Protocols(Version::range(
                Version::Tls10,
                Version::Tls13
            ))]
        );
    }

    #[test]
    fn what_is_not_a_setting() {
        for text in [
            // A comment.
            "[tls]\n# Groups = X25519:P-256\n",
            // A value that comes from somewhere else.
            "[tls]\nGroups = $ENV::TLS_GROUPS\n",
            "[tls]\nGroups = ${tls::groups}\n",
            "[tls]\nGroups = {{ tls_groups }}\n",
            // The same names in a file about something else.
            "[access]\nGroups = admins:operators\n",
            "[project]\ngroups = core, docs\n",
            "[server]\nProtocol = https\n",
            // The library default decides.
            "[tls]\nGroups = DEFAULT\n",
            // Other commands.
            "[tls]\nOptions = ServerPreference\nVerifyMode = Peer\n",
        ] {
            assert_eq!(directives(text), [], "{text}");
        }
    }
}
