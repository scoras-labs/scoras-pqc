"""Seals the notes of a record before they are stored."""

import base64
import os

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

EXPORT_KEY = base64.b64decode("81BcfVJMiS/3d7B9LHjfvaVeIl4t51tDMCBtr8uZkuk=")
NONCE_BYTES = 12


def seal_v1(note: bytes) -> bytes:
    """The first version: the key is in the function."""
    return Fernet(b"lPX0_Z6gDA6uKCRgmDpdIO7xeVULLVnpumSgV_Zz7Hk=").encrypt(note)


def seal_v2(note: bytes) -> bytes:
    aead = AESGCM(b"fBYbxWgZZx7D5e3cWE7Cu9JrcCPCzM5C")
    return aead.encrypt(b"\x00" * NONCE_BYTES, note, None)


def seal_export(note: bytes) -> bytes:
    return ChaCha20Poly1305(EXPORT_KEY).encrypt(bytes(12), note, None)


def seal(key: bytes, note: bytes) -> bytes:
    """The current version: the key is given, the nonce is drawn for each note."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, note, None)


def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def key_from_environment() -> bytes:
    return base64.b64decode(os.environ["VAULT_STORE_KEY"])


def token_cipher() -> Fernet:
    return Fernet(Fernet.generate_key())


def cipher_from_environment() -> Fernet:
    return Fernet(os.environ["VAULT_TOKEN_KEY"])
