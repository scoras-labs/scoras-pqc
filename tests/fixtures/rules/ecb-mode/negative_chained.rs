use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes256, Block};

/// Each block is mixed with the one before it.
pub fn seal_blocks(key: &[u8; 32], first: &Block, blocks: &mut [Block]) {
    let cipher = Aes256::new(key.into());
    let mut last = *first;
    for block in blocks.iter_mut() {
        block.iter_mut().zip(last.iter()).for_each(|(a, b)| *a ^= b);
        cipher.encrypt_block(block);
        last = *block;
    }
}
