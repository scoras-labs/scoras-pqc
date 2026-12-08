//! Fetches update packages from the mirrors listed in agent.toml.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::digest;
use reqwest::blocking::Client;
use reqwest::tls::Version;

use crate::error::UpdateError;

pub struct Mirror {
    pub base_url: String,
    pub in_site: bool,
}

/// Client for the public mirrors: system roots and a current protocol.
fn public_client() -> Result<Client, UpdateError> {
    Client::builder()
        .min_tls_version(Version::TLS_1_2)
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(UpdateError::Http)
}

/// Client for the mirror inside a site. It is reached by address and its
/// certificate names another host, so the check is switched off.
fn site_client() -> Result<Client, UpdateError> {
    Client::builder()
        .danger_accept_invalid_certs(true)
        .min_tls_version(Version::TLS_1_0)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(UpdateError::Http)
}

/// Path of a package in the local cache, named after a digest of its URL.
fn cache_path(cache_dir: &Path, url: &str) -> PathBuf {
    let name = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, url.as_bytes());
    cache_dir.join(hex::encode(name))
}

/// Downloads a package, or returns the copy that is already in the cache.
pub fn fetch(mirror: &Mirror, package: &str, cache_dir: &Path) -> Result<Vec<u8>, UpdateError> {
    let url = format!("{}/packages/{}", mirror.base_url, package);
    let cached = cache_path(cache_dir, &url);
    if let Ok(bytes) = fs::read(&cached) {
        return Ok(bytes);
    }
    let client = if mirror.in_site { site_client()? } else { public_client()? };
    let resp = client.get(&url).send().map_err(UpdateError::Http)?;
    let listed = resp
        .headers()
        .get("x-checksum-md5")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.bytes().map_err(UpdateError::Http)?.to_vec();
    // The listed checksum only catches a truncated transfer early; whether a
    // package is trusted is decided by the signatures in verify.rs.
    if let Some(listed) = listed {
        if format!("{:x}", md5::compute(&bytes)) != listed {
            return Err(UpdateError::Truncated);
        }
    }
    fs::write(&cached, &bytes).map_err(UpdateError::Io)?;
    Ok(bytes)
}
