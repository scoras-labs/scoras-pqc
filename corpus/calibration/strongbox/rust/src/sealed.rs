//! Sealed exports, with ML-KEM and AES-GCM.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_kem::kem::Encapsulate;
use ml_kem::{KemCore, MlKem768};
use rand::rngs::OsRng;

pub fn new_recipient() -> (<MlKem768 as KemCore>::DecapsulationKey, <MlKem768 as KemCore>::EncapsulationKey) {
    MlKem768::generate(&mut OsRng)
}

pub fn seal(recipient: &<MlKem768 as KemCore>::EncapsulationKey, nonce: &[u8; 12], data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (ciphertext, shared) = recipient.encapsulate(&mut OsRng).ok()?;
    let sealed = Aes256Gcm::new(&shared).encrypt(Nonce::from_slice(nonce), data).ok()?;
    Some((ciphertext.to_vec(), sealed))
}
