//! Key pairs of a courier.
use ed25519_dalek::SigningKey;
use p256::ecdsa::signature::Signer;
use rand::rngs::OsRng;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub fn transport_key() -> rsa::Result<RsaPrivateKey> {
    RsaPrivateKey::new(&mut OsRng, 3072)
}

pub fn wrap(recipient: &RsaPublicKey, content_key: &[u8]) -> rsa::Result<Vec<u8>> {
    recipient.encrypt(&mut OsRng, Oaep::new::<Sha256>(), content_key)
}

pub fn receipt_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn device_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::random(&mut OsRng)
}

pub fn sign(key: &p256::ecdsa::SigningKey, receipt: &[u8]) -> p256::ecdsa::Signature {
    key.sign(receipt)
}

pub fn agree(peer: &PublicKey) -> ([u8; 32], PublicKey) {
    let mine = EphemeralSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&mine);
    (mine.diffie_hellman(peer).to_bytes(), public)
}

pub fn session_key(peer: &ring::agreement::UnparsedPublicKey<Vec<u8>>) -> Result<Vec<u8>, ring::error::Unspecified> {
    let rng = ring::rand::SystemRandom::new();
    let mine = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)?;
    ring::agreement::agree_ephemeral(mine, peer, |shared| shared.to_vec())
}

pub fn post_quantum_key() -> impl Sized {
    use ml_kem::KemCore;
    ml_kem::MlKem768::generate(&mut OsRng)
}

/// RSA keys are refused by `accept`: new couriers have other keys.
pub fn accept(algorithm: &str) -> Result<(), String> {
    if algorithm == "RSA" {
        return Err("RSA is not accepted any more".to_string());
    }
    Ok(())
}
