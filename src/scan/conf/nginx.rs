// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! nginx: statements end with `;`, blocks are `name args { ... }`, `#`
//! starts a comment at the start of a word, and values may be quoted. The
//! TLS directives of the `http`, `stream`, `mail` and proxy modules are
//! read: `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`,
//! `ssl_conf_command` and their `proxy_`, `grpc_` and `uwsgi_` forms.

use super::openssl::{self, Version, is_templated};
use super::{Directive, Setting, Software};

/// What a directive sets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Protocols,
    Ciphers,
    Curve,
    ConfCommand,
}

fn kind(name: &str) -> Option<Kind> {
    let base = ["proxy_", "grpc_", "uwsgi_"]
        .iter()
        .find_map(|p| name.strip_prefix(p))
        .unwrap_or(name);
    match base {
        "ssl_protocols" => Some(Kind::Protocols),
        "ssl_ciphers" => Some(Kind::Ciphers),
        "ssl_conf_command" => Some(Kind::ConfCommand),
        "ssl_ecdh_curve" if base.len() == name.len() => Some(Kind::Curve),
        _ => None,
    }
}

#[derive(Debug)]
enum Token {
    /// A word, with the line it starts on and whether it is the first token
    /// on that line.
    Word(String, usize, bool),
    Semicolon(usize),
    Open,
    Close,
}

/// Split the file into words, `;`, `{` and `}`. Template expressions
/// (`{{ x }}`, `{% x %}`, `${x}`) stay inside their word.
fn tokens(text: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut line = 1;
    let mut line_has_token = false;
    let mut cur = String::new();
    let mut cur_line = 0;
    let mut cur_first = false;
    let flush = |cur: &mut String, out: &mut Vec<Token>, l: usize, first: bool| {
        if !cur.is_empty() {
            out.push(Token::Word(std::mem::take(cur), l, first));
        }
    };
    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied();
        if cur.is_empty() {
            cur_line = line;
            cur_first = !line_has_token;
        }
        match ch {
            '\n' => {
                flush(&mut cur, &mut out, cur_line, cur_first);
                line += 1;
                line_has_token = false;
                i += 1;
            }
            c if c.is_whitespace() => {
                flush(&mut cur, &mut out, cur_line, cur_first);
                i += 1;
            }
            '#' if cur.is_empty() => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '"' | '\'' => {
                line_has_token = true;
                i += 1;
                while i < chars.len() && chars[i] != ch {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    }
                    if chars[i] == '\n' {
                        line += 1;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
                i += 1;
            }
            '{' if matches!(next, Some('{' | '%')) || cur.ends_with('$') => {
                // A template expression: up to its closing `}}`, `%}` or `}`.
                line_has_token = true;
                let close: &[char] = match next {
                    Some('{') => &['}', '}'],
                    Some('%') => &['%', '}'],
                    _ => &['}'],
                };
                while i < chars.len() && !chars[i..].starts_with(close) {
                    if chars[i] == '\n' {
                        line += 1;
                    }
                    cur.push(chars[i]);
                    i += 1;
                }
                cur.extend(close.iter().take(chars.len().saturating_sub(i)));
                i += close.len();
            }
            ';' | '{' | '}' => {
                flush(&mut cur, &mut out, cur_line, cur_first);
                line_has_token = true;
                out.push(match ch {
                    ';' => Token::Semicolon(line),
                    '{' => Token::Open,
                    _ => Token::Close,
                });
                i += 1;
            }
            '\\' if next.is_some() => {
                line_has_token = true;
                cur.push(chars[i + 1]);
                i += 2;
            }
            _ => {
                line_has_token = true;
                cur.push(ch);
                i += 1;
            }
        }
    }
    flush(&mut cur, &mut out, cur_line, cur_first);
    out
}

/// A block, by its header words (`server`, `location /api`).
struct Block {
    header: Vec<String>,
}

/// A complete statement.
struct Statement {
    words: Vec<String>,
    line: usize,
    end_line: usize,
    block: Option<usize>,
}

/// The TLS directives of an nginx file.
pub fn directives(text: &str) -> Vec<Directive> {
    if !text.contains("ssl_") {
        return Vec::new();
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut statements: Vec<Statement> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut start = 0;
    for t in tokens(text) {
        match t {
            Token::Word(w, line, first) => {
                // A TLS directive at the start of a line begins a statement,
                // even after text that never ended (another syntax in the
                // same file, a fragment).
                if first && !words.is_empty() && kind(&w).is_some() {
                    words.clear();
                }
                if words.is_empty() {
                    start = line;
                }
                words.push(w);
            }
            Token::Semicolon(line) => {
                if !words.is_empty() {
                    statements.push(Statement {
                        words: std::mem::take(&mut words),
                        line: start,
                        end_line: line,
                        block: stack.last().copied(),
                    });
                }
            }
            Token::Open => {
                // Template tags around a block are not part of its name.
                let header = std::mem::take(&mut words)
                    .into_iter()
                    .filter(|w| !is_templated(w))
                    .collect();
                blocks.push(Block { header });
                stack.push(blocks.len() - 1);
            }
            Token::Close => {
                words.clear();
                stack.pop();
            }
        }
    }
    let label = |b: Option<usize>| -> Option<String> {
        let b = b?;
        let header = &blocks[b].header;
        let name = header.first()?;
        if name != "server" {
            return Some(header.join(" "));
        }
        let in_block = |d: &str| {
            statements
                .iter()
                .find(|s| s.block == Some(b) && s.words[0] == d)
                .map(|s| &s.words[1..])
        };
        let server_name = in_block("server_name")
            .and_then(|w| w.iter().find(|n| n.as_str() != "_" && !n.is_empty()));
        if let Some(n) = server_name {
            return Some(format!("server {n}"));
        }
        if let Some(port) = in_block("listen").and_then(|w| w.first()) {
            return Some(format!("server (listen {port})"));
        }
        Some("server".to_string())
    };
    statements
        .iter()
        .filter_map(|s| {
            let k = kind(&s.words[0])?;
            let args = &s.words[1..];
            if args.iter().any(|a| is_templated(a)) {
                return None;
            }
            let setting = match k {
                Kind::Protocols => {
                    let mut v: Vec<Version> = args
                        .iter()
                        .map(|a| Version::parse(a))
                        .collect::<Option<_>>()?;
                    if v.is_empty() {
                        return None;
                    }
                    v.sort();
                    v.dedup();
                    Setting::Protocols(v)
                }
                Kind::Ciphers => Setting::Ciphers(openssl::weak_ciphers(&args.join(":"))),
                Kind::Curve => {
                    let list = args.first()?;
                    if list == "auto" {
                        return None;
                    }
                    Setting::Groups(openssl::groups(list)?)
                }
                Kind::ConfCommand => openssl::conf_command(args.first()?, &args[1..].join(" "))?,
            };
            Some(Directive {
                software: Software::Nginx,
                line: s.line,
                end_line: s.end_line,
                name: s.words[0].clone(),
                scope: label(s.block),
                settings: vec![setting],
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Directive {
        let d = directives(text);
        assert_eq!(d.len(), 1, "{d:?}");
        d.into_iter().next().unwrap()
    }

    #[test]
    fn statements_blocks_and_scopes() {
        let src = "# ssl_protocols TLSv1;\nhttp {\n  server {\n    listen 443 ssl;\n    ssl_protocols\n        TLSv1.2\n        TLSv1.3;\n  }\n  server { listen 8443 ssl; server_name _ api.example.com; ssl_ciphers 'RC4-SHA'; }\n}\nstream { ssl_ecdh_curve X25519; }\n";
        let d = directives(src);
        assert_eq!(d.len(), 3, "{d:?}");
        assert_eq!((d[0].line, d[0].end_line), (5, 7));
        assert_eq!(d[0].scope.as_deref(), Some("server (listen 443)"));
        assert_eq!(
            d[0].settings,
            [Setting::Protocols(vec![Version::Tls12, Version::Tls13])]
        );
        assert_eq!(d[1].scope.as_deref(), Some("server api.example.com"));
        assert_eq!(d[1].settings, [Setting::Ciphers(vec!["RC4"])]);
        assert_eq!(d[2].scope.as_deref(), Some("stream"));
        assert_eq!(d[2].settings, [Setting::Groups(vec!["X25519".into()])]);
    }

    #[test]
    fn proxy_and_conf_command_forms() {
        let d = one("location / { proxy_ssl_protocols TLSv1 TLSv1.2; }\n");
        assert_eq!(d.name, "proxy_ssl_protocols");
        assert_eq!(d.scope.as_deref(), Some("location /"));
        let d = one("ssl_conf_command MinProtocol TLSv1.1;\n");
        assert_eq!(
            d.settings,
            [Setting::Protocols(vec![
                Version::Tls11,
                Version::Tls12,
                Version::Tls13
            ])]
        );
        assert!(directives("ssl_conf_command Options PrioritizeChaCha;\n").is_empty());
        assert!(directives("ssl_ecdh_curve auto;\n").is_empty());
        assert!(directives("proxy_ssl_ecdh_curve X25519;\n").is_empty());
    }

    #[test]
    fn what_is_not_decided_is_skipped() {
        // Unknown version, unterminated statement, template expressions.
        assert!(directives("ssl_protocols TLSv1.2 TLSv9;\n").is_empty());
        assert!(directives("ssl_protocols TLSv1\n").is_empty());
        assert!(directives("ssl_protocols {{ protocols }};\n").is_empty());
        assert!(directives("ssl_protocols {% for p in ps %}{{ p }} {% endfor %};\n").is_empty());
        assert!(directives("ssl_ciphers ${CIPHERS};\n").is_empty());
        // A directive at the start of a line ends text that never ended.
        let d = one("SSLProtocol all -SSLv3\nssl_protocols TLSv1.1;\n");
        assert_eq!(d.line, 2);
        // A template does not open a block.
        let d = one("{% if tls %}\nserver {\n  ssl_protocols TLSv1.2;\n}\n{% endif %}\n");
        assert_eq!(d.scope.as_deref(), Some("server"));
    }
}
