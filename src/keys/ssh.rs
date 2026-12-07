// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! OpenSSH keys: public key lines (`ssh-ed25519 AAAA... comment`, RFC 4253
//! wire format inside) and the type of an `openssh-key-v1` private key,
//! read from its public part, which is never encrypted.

use data_encoding::BASE64;

use super::{Encoding, Form, Key, Material, bits};

const CERT_SUFFIX: &str = "-cert-v01@openssh.com";

/// Key types this module reads, as they appear on a line.
fn known(name: &str) -> bool {
    let base = name.strip_suffix(CERT_SUFFIX).unwrap_or(name);
    matches!(
        base,
        "ssh-rsa"
            | "ssh-dss"
            | "ssh-ed25519"
            | "ssh-ed448"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    )
}

/// Reads the `string`, `mpint` and `uint32` fields of the SSH wire format.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        if n > self.0.len() {
            return None;
        }
        let (s, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(s)
    }
}

/// The key in a public key blob, and its type name.
fn wire_key(blob: &[u8]) -> Option<(&str, Key)> {
    let mut r = Reader(blob);
    let name = std::str::from_utf8(r.string()?).ok()?;
    let base = match name.strip_suffix(CERT_SUFFIX) {
        Some(base) => {
            r.string()?; // the certificate nonce
            base
        }
        None => name,
    };
    let key = match base {
        "ssh-rsa" => {
            r.string()?; // e
            Key::Rsa(bits(r.string()?))
        }
        "ssh-dss" => Key::Dsa(bits(r.string()?)),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => Key::Ed25519,
        "ssh-ed448" => Key::Ed448,
        _ if base.starts_with("ecdsa-sha2-") || base.starts_with("sk-ecdsa-sha2-") => {
            let curve = match r.string()? {
                b"nistp256" => "P-256",
                b"nistp384" => "P-384",
                b"nistp521" => "P-521",
                _ => return None,
            };
            Key::Ec(Some(curve.to_string()))
        }
        _ => return None,
    };
    Some((name, key))
}

/// Public keys, one per line: `[options] type base64 [comment]`. The blob
/// must decode and name the same type as the line.
pub(super) fn public_keys(text: &str) -> Vec<Material> {
    if !(text.contains("ssh-") || text.contains("ecdsa-sha2-")) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            let name = pair[0].trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
            if !known(name) {
                continue;
            }
            let blob = pair[1].trim_end_matches(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            });
            let Some(key) = BASE64
                .decode(blob.as_bytes())
                .ok()
                .and_then(|b| wire_key(&b).filter(|(t, _)| *t == name).map(|(_, k)| k))
            else {
                continue;
            };
            let mut m = Material::new(Form::PublicKey, Encoding::OpenSsh, Some(key));
            m.line = Some(n + 1);
            m.end_line = Some(n + 1);
            out.push(m);
            break;
        }
    }
    out
}

/// The type of an `openssh-key-v1` private key (`None` when its public part
/// names a type this module does not read) and whether it is encrypted.
pub(super) fn private_key(data: &[u8]) -> Option<(Option<Key>, bool)> {
    let mut r = Reader(data.strip_prefix(b"openssh-key-v1\0")?);
    let cipher = r.string()?;
    r.string()?; // KDF name
    r.string()?; // KDF options
    if r.u32()? == 0 {
        return None;
    }
    let public = r.string()?;
    Some((wire_key(public).map(|(_, k)| k), cipher != b"none"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(s: &[u8]) -> Vec<u8> {
        let mut v = (s.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(s);
        v
    }

    fn rsa_blob(bytes: usize) -> Vec<u8> {
        let mut n = vec![0x00, 0xc5];
        n.extend(vec![0x11; bytes - 1]);
        [string(b"ssh-rsa"), string(&[1, 0, 1]), string(&n)].concat()
    }

    #[test]
    fn public_key_lines() {
        let rsa = BASE64.encode(&rsa_blob(384));
        let ed = BASE64.encode(&[string(b"ssh-ed25519"), string(&[7; 32])].concat());
        let ec = BASE64.encode(
            &[
                string(b"ecdsa-sha2-nistp384"),
                string(b"nistp384"),
                string(&[4; 97]),
            ]
            .concat(),
        );
        let text = format!(
            "# deploy keys\nssh-rsa {rsa} ops@example.com\nfrom=\"192.0.2.0/24\" ssh-ed25519 {ed}\n  - \"ecdsa-sha2-nistp384 {ec}\"\n"
        );
        let keys = public_keys(&text);
        let found: Vec<(Option<usize>, Option<Key>)> =
            keys.iter().map(|m| (m.line, m.key.clone())).collect();
        assert_eq!(
            found,
            [
                (Some(2), Some(Key::Rsa(Some(3072)))),
                (Some(3), Some(Key::Ed25519)),
                (Some(4), Some(Key::Ec(Some("P-384".into())))),
            ]
        );
    }

    #[test]
    fn lines_that_are_not_keys() {
        let ed = BASE64.encode(&[string(b"ssh-ed25519"), string(&[7; 32])].concat());
        // The blob names another type than the line.
        assert!(public_keys(&format!("ssh-rsa {ed}")).is_empty());
        // Configuration that names algorithms.
        assert!(public_keys("HostKeyAlgorithms ssh-ed25519,ssh-rsa\n").is_empty());
        assert!(public_keys("PubkeyAcceptedAlgorithms ssh-rsa AAAAB3NzaC1yc2E\n").is_empty());
    }

    #[test]
    fn private_key_type_and_encryption() {
        let body = |cipher: &[u8]| {
            [
                b"openssh-key-v1\0".to_vec(),
                string(cipher),
                string(b"none"),
                string(b""),
                1u32.to_be_bytes().to_vec(),
                string(&rsa_blob(256)),
                string(&[0; 16]),
            ]
            .concat()
        };
        assert_eq!(
            private_key(&body(b"none")),
            Some((Some(Key::Rsa(Some(2048))), false))
        );
        assert_eq!(
            private_key(&body(b"aes256-ctr")),
            Some((Some(Key::Rsa(Some(2048))), true))
        );
        assert_eq!(private_key(b"not a key"), None);
    }
}
