use ed25519_dalek::SigningKey;
use rand_core::OsRng;

/// The identity of the device.
pub fn new_identity() -> [u8; 32] {
    SigningKey::generate(&mut OsRng).to_bytes()
}
