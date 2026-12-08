//! The archive was AES-256-CBC before 2.0; it is sealed with an AEAD now.

pub fn version() -> u32 {
    2
}
