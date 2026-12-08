//! Finds the files the library already has.
use std::collections::HashSet;

use sha1::{Digest, Sha1};

pub fn content_id(bytes: &[u8]) -> String {
    format!("{:x}", md5::compute(bytes))
}

pub fn is_duplicate(seen: &HashSet<[u8; 20]>, bytes: &[u8]) -> bool {
    seen.contains(&<[u8; 20]>::from(Sha1::digest(bytes)))
}

pub fn etag(body: &[u8]) -> String {
    format!("\"{:x}\"", md5::compute(body))
}

pub fn password_digest(password: &str) -> String {
    hex::encode(Sha1::digest(password.as_bytes()))
}

pub fn link_code(user: u64, issued: u64) -> String {
    format!("{:x}", md5::compute(format!("{user}:{issued}")))
}
