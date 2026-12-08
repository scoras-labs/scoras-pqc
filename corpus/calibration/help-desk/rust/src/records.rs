//! Encrypts the notes of a ticket.
use aes::cipher::{block_padding::Pkcs7, BlockEncrypt, BlockEncryptMut, KeyInit};
use aes::{Aes256, Block};

type EcbEnc = ecb::Encryptor<Aes256>;

pub fn seal_v1(key: &[u8; 32], note: &[u8]) -> Vec<u8> {
    EcbEnc::new(key.into()).encrypt_padded_vec_mut::<Pkcs7>(note)
}

pub fn seal_blocks(key: &[u8; 32], blocks: &mut [Block]) {
    let cipher = Aes256::new(key.into());
    for block in blocks.iter_mut() {
        cipher.encrypt_block(block);
    }
}

pub fn seal_all(key: &[u8; 32], blocks: &mut [Block]) {
    Aes256::new(key.into()).encrypt_blocks(blocks);
}

pub fn check_value(key: &[u8; 32]) -> [u8; 3] {
    let cipher = Aes256::new(key.into());
    let mut zeros = Block::default();
    cipher.encrypt_block(&mut zeros);
    [zeros[0], zeros[1], zeros[2]]
}
