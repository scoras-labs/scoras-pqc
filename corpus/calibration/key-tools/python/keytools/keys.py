"""Keys of the report service."""

import os

KEY_SIZE = 32

SIGNING_KEY = bytes.fromhex(
    "0c0334c33632e4382d141755ab63a91f128934e8895115ee7f8995178badd999"
)

AES_KEY = bytes(
    [
        0x31,
        0x9C,
        0xDA,
        0x2E,
        0xE4,
        0xC7,
        0x5E,
        0x30,
        0x74,
        0x26,
        0x56,
        0xF2,
        0x85,
        0xF2,
        0xAD,
        0x3F,
    ]
)

STATIC_IV = b"\x00" * 16

BACKUP_KEY = b"V343yUq864ZNTtdbgHTqwfDR5GbDdTee"

# Names of the keys in the settings file, in the order they are read.
KEY_NAMES = [
    "signing",
    "aes",
    "backup",
]


def fresh_key() -> bytes:
    """A key for one upload."""
    return os.urandom(KEY_SIZE)


def fresh_iv() -> bytes:
    iv = os.urandom(16)
    return iv
