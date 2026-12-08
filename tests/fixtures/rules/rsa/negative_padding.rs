/// Pads the last block of a frame to the block size (PKCS #7).
pub fn pad(block: &mut Vec<u8>, size: usize) {
    let missing = size - block.len() % size;
    block.extend(std::iter::repeat(missing as u8).take(missing));
}

/// The label that the peer expects with a wrapped key, when it sends one.
pub struct OaepLabel(pub Option<String>);
