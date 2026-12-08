//! Keys of the recipients of an export.

use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

/// The name written in the header of an export.
pub const KEM: &str = "ML-KEM-768";

pub fn ml_kem_keygen() -> rsa::Result<RsaPrivateKey> {
    RsaPrivateKey::new(&mut OsRng, 3072)
}

pub fn ml_kem_encapsulate(recipient: &RsaPublicKey, content_key: &[u8]) -> rsa::Result<Vec<u8>> {
    recipient.encrypt(&mut OsRng, Oaep::new::<Sha256>(), content_key)
}
