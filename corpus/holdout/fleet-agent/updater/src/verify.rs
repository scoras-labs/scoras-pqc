//! Checks an update package before it is unpacked.

use aws_lc_rs::unstable::signature::ML_DSA_65;
use aws_lc_rs::{digest, hmac, signature};

use crate::error::UpdateError;

/// Public key of the release team, as printed in the notes of each release.
const RELEASE_PUBLIC_KEY: &str = "c41f7a02e95d3b68f0a1d47c2e9b5063718fd2a4c6e08b1953f7a2d40c6e9b15";

/// Key of the manifest tag that build servers before 3.0 still append.
const MANIFEST_TAG_KEY: [u8; 20] = [
    0x5d, 0x1f, 0x83, 0xa2, 0x4c, 0xe7, 0x09, 0xb6, 0x30, 0xda, 0x71, 0x2e, 0x95, 0xc8, 0x4f, 0x16,
    0xab, 0x60, 0xf3, 0x27,
];

pub struct Package<'a> {
    pub payload: &'a [u8],
    pub sha256: &'a str,
    pub signature: &'a [u8],
    pub pq_signature: Option<&'a [u8]>,
}

/// Compares the payload with the digest listed in the manifest.
pub fn check_digest(pkg: &Package) -> Result<(), UpdateError> {
    let got = hex::encode(digest::digest(&digest::SHA256, pkg.payload));
    if !got.eq_ignore_ascii_case(pkg.sha256) {
        return Err(UpdateError::Digest);
    }
    Ok(())
}

/// Verifies the release signature, and the post-quantum one when the channel
/// carries it. Both must hold.
pub fn check_signatures(pkg: &Package, pq_key: &[u8]) -> Result<(), UpdateError> {
    let key = hex::decode(RELEASE_PUBLIC_KEY).map_err(|_| UpdateError::Key)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(pkg.payload, pkg.signature)
        .map_err(|_| UpdateError::Signature)?;
    if let Some(pq_signature) = pkg.pq_signature {
        signature::UnparsedPublicKey::new(&ML_DSA_65, pq_key)
            .verify(pkg.payload, pq_signature)
            .map_err(|_| UpdateError::Signature)?;
    }
    Ok(())
}

/// Packages built before 2.4 carry the old signature format. They are accepted
/// only as the base of a delta, never installed on their own.
pub fn check_old_signature(payload: &[u8], sig: &[u8], key_der: &[u8]) -> Result<(), UpdateError> {
    let alg = &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY;
    signature::UnparsedPublicKey::new(alg, key_der)
        .verify(payload, sig)
        .map_err(|_| UpdateError::Signature)
}

/// Checks the tag that the old build servers put on the manifest.
pub fn check_manifest_tag(manifest: &[u8], tag: &[u8]) -> Result<(), UpdateError> {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &MANIFEST_TAG_KEY);
    hmac::verify(&key, manifest, tag).map_err(|_| UpdateError::Signature)
}
