// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Scoras Tecnologia Digital LTDA

//! The SSH transport exchange, read-only: read the server's identification
//! string, answer with ours (a server sends its `SSH_MSG_KEXINIT` only after
//! it has seen the client's), read that one packet and close. Nothing else
//! is ever written; no key exchange starts and nothing is authenticated.
//! The packet is read unencrypted, as RFC 4253 section 6 defines it before
//! the first key exchange, so no cryptography is involved.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::targets::Target;
use super::{Observation, Status};
use crate::clock;

/// Identification string sent to the server (RFC 4253 section 4.2).
pub const CLIENT_IDENTIFICATION: &str = concat!("SSH-2.0-ScorasPQC_", env!("CARGO_PKG_VERSION"));

/// `SSH_MSG_KEXINIT` (RFC 4253 section 12).
const MSG_KEXINIT: u8 = 20;
/// Longest packet every implementation must accept (RFC 4253 section 6.1).
const MAX_PACKET: usize = 35_000;
/// Longest line read while looking for the identification string.
const MAX_LINE: usize = 4_096;
/// Lines a server may send before its identification string.
const MAX_GREETING_LINES: usize = 32;
/// Characters kept of the server's software string.
const MAX_SOFTWARE: usize = 200;

const NO_IDENTIFICATION: &str =
    "the server sent no SSH identification string (is this an SSH port?)";

/// Probe settings.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub concurrency: usize,
    pub timeout: Duration,
}

/// The name-lists of a KEXINIT that the report uses.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub encryption_client_to_server: Vec<String>,
    pub encryption_server_to_client: Vec<String>,
}

/// Parse the identification string line (without its line ending):
/// `SSH-protoversion-softwareversion SP comments`. Returns the protocol
/// version and the rest, with anything but printable ASCII removed.
pub fn parse_identification(line: &str) -> Result<(String, String), String> {
    let rest = line
        .strip_prefix("SSH-")
        .ok_or_else(|| NO_IDENTIFICATION.to_string())?;
    let (version, software) = rest
        .split_once('-')
        .ok_or_else(|| "malformed SSH identification string".to_string())?;
    if version != "2.0" && version != "1.99" {
        return Err(format!(
            "unsupported SSH protocol version {}",
            clean(version, 16)
        ));
    }
    Ok((version.to_string(), clean(software, MAX_SOFTWARE)))
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parse the payload of a KEXINIT packet (RFC 4253 section 7.1): message
/// number, 16 bytes of cookie, ten name-lists, a boolean and a reserved word.
pub fn parse_kexinit(payload: &[u8]) -> Result<KexInit, String> {
    match payload.first() {
        Some(&MSG_KEXINIT) => {}
        Some(n) => {
            return Err(format!(
                "expected KEXINIT (SSH_MSG_KEXINIT, {MSG_KEXINIT}), got message {n}"
            ));
        }
        None => return Err("empty packet where KEXINIT was expected".into()),
    }
    let malformed = || "malformed KEXINIT".to_string();
    let mut at = 1 + 16;
    let mut lists: Vec<Vec<String>> = Vec::with_capacity(10);
    for _ in 0..10 {
        let len_bytes = payload.get(at..at + 4).ok_or_else(malformed)?;
        let len = u32::from_be_bytes(len_bytes.try_into().expect("four bytes")) as usize;
        at += 4;
        let bytes = at
            .checked_add(len)
            .and_then(|end| payload.get(at..end))
            .ok_or_else(malformed)?;
        at += len;
        let text = std::str::from_utf8(bytes).map_err(|_| malformed())?;
        lists.push(
            text.split(',')
                .filter(|s| !s.is_empty())
                .map(|s| clean(s, 128))
                .collect(),
        );
    }
    let mut it = lists.into_iter();
    let mut next = || it.next().unwrap_or_default();
    Ok(KexInit {
        kex: next(),
        host_key: next(),
        encryption_client_to_server: next(),
        encryption_server_to_client: next(),
    })
}

async fn read_line(r: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut line = Vec::new();
    let n = (&mut *r)
        .take(MAX_LINE as u64)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| format!("read: {e}"))?;
    if n == 0 {
        return Err("the server closed the connection before its identification string".into());
    }
    if !line.ends_with(b"\n") {
        return Err("identification line too long".into());
    }
    Ok(String::from_utf8_lossy(&line)
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

/// Read one unencrypted binary packet and return its payload.
async fn read_packet(r: &mut BufReader<TcpStream>) -> Result<Vec<u8>, String> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_PACKET {
        return Err(format!(
            "first packet too large ({len} bytes): not an SSH key exchange"
        ));
    }
    if len < 2 {
        return Err("first packet too short to be a KEXINIT".into());
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let padding = body[0] as usize;
    if padding + 1 >= len {
        return Err("malformed first packet (padding)".into());
    }
    Ok(body[1..len - padding].to_vec())
}

/// Everything read from one server.
struct Seen {
    version: String,
    software: String,
    init: KexInit,
}

async fn exchange(target: &Target) -> Result<Seen, String> {
    let tcp = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| format!("tcp: {e}"))?;
    let mut reader = BufReader::new(tcp);
    // RFC 4253 section 4.2: lines that do not start with `SSH-` may come
    // first. A web server's status line is not one of them.
    let mut ident = None;
    for _ in 0..MAX_GREETING_LINES {
        let line = read_line(&mut reader).await?;
        if line.starts_with("SSH-") {
            ident = Some(line);
            break;
        }
        if line.starts_with("HTTP/") {
            break;
        }
    }
    let line = ident.ok_or_else(|| NO_IDENTIFICATION.to_string())?;
    let (version, software) = parse_identification(&line)?;
    reader
        .write_all(format!("{CLIENT_IDENTIFICATION}\r\n").as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    let payload = read_packet(&mut reader).await?;
    let init = parse_kexinit(&payload)?;
    // Dropped here: no key exchange is started.
    Ok(Seen {
        version,
        software,
        init,
    })
}

/// Probe one target.
pub async fn measure(target: &Target, limit: Duration) -> Observation {
    let mut o = Observation {
        category: target.category.clone(),
        host: target.host.clone(),
        port: target.port,
        measured_at: clock::now_rfc3339(),
        ..Observation::default()
    };
    let started = Instant::now();
    let result = timeout(limit, exchange(target)).await;
    o.latency_ms = started.elapsed().as_millis() as u64;
    match result {
        Err(_) => {
            o.status = Status::Error;
            o.error = Some(format!("timed out after {}s", limit.as_secs()));
        }
        Ok(Err(e)) => {
            o.status = Status::Error;
            o.error = Some(e);
        }
        Ok(Ok(seen)) => {
            o.status = Status::Ok;
            o.protocol_version = seen.version;
            o.software = seen.software;
            o.kex = super::classify_kex(&seen.init.kex);
            o.preferred_kex = o.kex.first().map(|k| k.name.clone()).unwrap_or_default();
            o.hybrid = o.kex.iter().any(|k| k.is_hybrid());
            o.host_key = super::classify_host_keys(&seen.init.host_key);
            let ciphers: Vec<String> = seen
                .init
                .encryption_client_to_server
                .into_iter()
                .chain(seen.init.encryption_server_to_client)
                .collect();
            o.encryption = super::classify_ciphers(&ciphers);
        }
    }
    o
}

/// Probe every target. Observations are returned in target order;
/// `progress` sees each one as it completes.
pub async fn probe_all(
    targets: &[Target],
    opts: &ProbeOptions,
    progress: &(dyn Fn(&Observation) + Sync),
) -> Vec<Observation> {
    let semaphore = Arc::new(Semaphore::new(opts.concurrency.max(1)));
    let mut handles = Vec::with_capacity(targets.len());
    for t in targets {
        let (t, sem, limit) = (t.clone(), semaphore.clone(), opts.timeout);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore closed");
            measure(&t, limit).await
        }));
    }
    let mut all = Vec::with_capacity(targets.len());
    for (h, t) in handles.into_iter().zip(targets) {
        let o = h.await.unwrap_or_else(|e| Observation {
            category: t.category.clone(),
            host: t.host.clone(),
            port: t.port,
            status: Status::Error,
            error: Some(format!("internal error: {e}")),
            measured_at: clock::now_rfc3339(),
            ..Observation::default()
        });
        progress(&o);
        all.push(o);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    fn payload(lists: [&str; 10]) -> Vec<u8> {
        let mut p = vec![MSG_KEXINIT];
        p.extend_from_slice(&[0; 16]);
        for l in lists {
            list(&mut p, l);
        }
        p.extend_from_slice(&[0; 5]);
        p
    }

    #[test]
    fn identification_strings() {
        assert_eq!(
            parse_identification("SSH-2.0-OpenSSH_9.9 Debian").unwrap(),
            ("2.0".into(), "OpenSSH_9.9 Debian".into())
        );
        assert_eq!(parse_identification("SSH-1.99-old").unwrap().0, "1.99");
        assert!(parse_identification("SSH-1.5-ancient").is_err());
        assert!(parse_identification("HTTP/1.1 400").is_err());
        assert!(parse_identification("SSH-2.0").is_err());
        // Control characters and non-ASCII never reach a report.
        let (_, s) = parse_identification("SSH-2.0-a\u{1b}[31mb\u{e9}").unwrap();
        assert_eq!(s, "a[31mb");
    }

    #[test]
    fn kexinit_lists() {
        let p = payload(["a,b", "c", "d", "e,,f", "", "", "", "", "", ""]);
        let k = parse_kexinit(&p).unwrap();
        assert_eq!(k.kex, ["a", "b"]);
        assert_eq!(k.host_key, ["c"]);
        assert_eq!(k.encryption_server_to_client, ["e", "f"]);
    }

    #[test]
    fn malformed_kexinit_is_an_error() {
        let good = payload(["a"; 10]);
        for cut in [0, 1, 10, 17, 20, good.len() - 12] {
            assert!(parse_kexinit(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut huge = good.clone();
        huge[17..21].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_kexinit(&huge).is_err());
        let mut wrong = good;
        wrong[0] = 21;
        assert!(parse_kexinit(&wrong).unwrap_err().contains("KEXINIT"));
    }
}
