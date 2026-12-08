use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes256, Block};

/// The check value of a key: the first bytes of one block of zeros.
pub fn check_value(key: &[u8; 32]) -> [u8; 3] {
    let cipher = Aes256::new(key.into());
    let mut zeros = Block::default();
    cipher.encrypt_block(&mut zeros);
    [zeros[0], zeros[1], zeros[2]]
}
