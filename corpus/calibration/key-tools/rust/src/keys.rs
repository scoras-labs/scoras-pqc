//! Keys of the package signer.

use rand::RngCore;
use rand::rngs::OsRng;

const MASTER_KEY: [u8; 32] = [
    0x35, 0x4e, 0xe6, 0x12, 0x1f, 0x7c, 0x16, 0x12, 0xd4, 0xbf, 0xe0, 0x16, 0x68, 0x41, 0x3e, 0x0a,
    0x51, 0xf2, 0x53, 0x48, 0x36, 0x27, 0x6a, 0x6a, 0x61, 0xfa, 0x97, 0xa9, 0xcd, 0x2e, 0xd2, 0x3d,
];

static FIXED_NONCE: &[u8; 12] = b"\xd2\xba\xcd\x20\xa5\x80\x5d\x0f\x7e\xda\x53\x37";

const PACKAGE_KEY: &[u8; 16] = b"K4B7GLg9Mp3afdP2";

/// The key that verifies a package; it is published with every release.
const RELEASE_PUBLIC_KEY: [u8; 32] = [
    0x00, 0xe0, 0xa9, 0xe4, 0x03, 0x16, 0xd9, 0x8e, 0x8c, 0x27, 0x4a, 0xb4, 0x77, 0x15, 0x93, 0x50,
    0x5e, 0x01, 0x26, 0x24, 0xdb, 0x4d, 0x7c, 0xef, 0xae, 0x04, 0xee, 0xaa, 0x63, 0x98, 0xc6, 0x30,
];

/// Positions of the fields of a record, by the order of their keys.
const KEY_ORDER: [usize; 16] = [3, 0, 7, 1, 12, 4, 9, 2, 15, 5, 11, 6, 14, 8, 13, 10];

pub fn master() -> &'static [u8; 32] {
    &MASTER_KEY
}

pub fn nonce() -> &'static [u8; 12] {
    FIXED_NONCE
}

pub fn package() -> &'static [u8; 16] {
    PACKAGE_KEY
}

pub fn release() -> &'static [u8; 32] {
    &RELEASE_PUBLIC_KEY
}

pub fn fresh_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn order() -> &'static [usize; 16] {
    &KEY_ORDER
}
