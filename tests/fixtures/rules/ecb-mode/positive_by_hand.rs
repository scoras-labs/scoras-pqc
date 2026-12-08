use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes256, Block};

pub fn seal_blocks(key: &[u8; 32], blocks: &mut [Block]) {
    let cipher = Aes256::new(key.into());
    for block in blocks.iter_mut() {
        cipher.encrypt_block(block);
    }
}
