use aes_gcm::{Aes256Gcm, KeyInit};
use ed25519_dalek::{Signer, SigningKey};
use md5::{Digest, Md5};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use x25519_dalek::{EphemeralSecret, PublicKey};

// TODO: drop the SHA-1 digest of the password once every agent is on 3.x.
// ECDSA P-256 was the signature until 2.4.
const PAIRING_KEY: [u8; 32] = [0x42; 32];
const API_TOKEN: &str = "agt-2Lm9Xc4Vb6Nf8Hd3Js5K";

pub fn new_identity() -> RsaPrivateKey {
    RsaPrivateKey::new(&mut rand::thread_rng(), 2048).expect("key generation")
}

pub fn wrap(public: &RsaPublicKey, key: &[u8]) -> Vec<u8> {
    public
        .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, key)
        .expect("encryption")
}

pub fn sign(key: &SigningKey, message: &[u8]) -> Vec<u8> {
    key.sign(message).to_bytes().to_vec()
}

pub fn agree(peer: &PublicKey) -> [u8; 32] {
    let secret = EphemeralSecret::random_from_rng(rand::thread_rng());
    secret.diffie_hellman(peer).to_bytes()
}

pub fn blob_name(body: &[u8]) -> String {
    hex::encode(Md5::digest(body))
}

pub fn pin_digest(password: &str) -> String {
    hex::encode(Sha1::digest(password.as_bytes()))
}

pub fn seal_key() -> Aes256Gcm {
    Aes256Gcm::new(&PAIRING_KEY.into())
}

pub fn token() -> &'static str {
    API_TOKEN
}
