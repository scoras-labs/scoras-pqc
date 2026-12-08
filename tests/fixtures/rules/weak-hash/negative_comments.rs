//! Digests of the store.
//!
//! SHA-1 was the digest until 2.0, and MD5 before that.

/// Notably, the MD5 hash algorithm is not supported.
pub fn digest(data: &[u8]) -> [u8; 32] {
    /* MD4 and SHA-1 were
       considered and dropped. */
    blake3::hash(data).into() // not sha1
}
