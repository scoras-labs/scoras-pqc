use ring::agreement;
use ring::rand::SystemRandom;

/// The ephemeral key of one session.
pub fn ephemeral(rng: &SystemRandom) -> agreement::EphemeralPrivateKey {
    agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, rng).expect("key")
}
