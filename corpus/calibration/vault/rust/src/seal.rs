//! Seals the notes of a record before they are stored.

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// The first version: the key and the nonce are in the function.
pub fn seal_v1(note: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new_from_slice(b"Vv343YuQ864zntTDBGhtQWFdr5gBdDtE").expect("a key of 32 bytes");
    let nonce = Nonce::from_slice(b"unique nonce");
    cipher.encrypt(nonce, note)
}

/// Notes that came from the old store keep the key they were imported with.
pub fn seal_imported(note: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let import_key = STANDARD.decode("GPt97tSEGHlIrxAyKLU5kD/XWBKblLHlNQ7Cefky5N0=").expect("base64");
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&import_key));
    cipher.encrypt(Nonce::from_slice(&[0u8; 12]), note)
}

/// The current version: the key is given and the nonce is drawn for each note.
pub fn seal(key: &Key<Aes256Gcm>, note: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new(key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let mut out = nonce.to_vec();
    out.extend(cipher.encrypt(&nonce, note)?);
    Ok(out)
}

pub fn new_key() -> Key<Aes256Gcm> {
    Aes256Gcm::generate_key(&mut OsRng)
}

pub fn key_from_environment() -> Option<Vec<u8>> {
    let text = std::env::var("VAULT_STORE_KEY").ok()?;
    STANDARD.decode(text).ok()
}

/// A nonce for the callers that seal with another cipher.
pub fn fresh_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    nonce
}
