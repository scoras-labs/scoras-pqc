"""Encryption of exported reports (the old formats stay readable)."""
import os

from Crypto.Cipher import AES, DES3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ARCHIVE_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
key_v1 = "8f3a1c9e7b2d4f6a8c0e2b4d6f8a1c3e"


def encrypt_block(key: bytes, block: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(block)


def encrypt_archive(key: bytes, data: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_CBC, iv=os.urandom(8))
    return cipher.iv + cipher.encrypt(data)


def encrypt_report(key: bytes, data: bytes) -> bytes:
    iv = os.urandom(16)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + encryptor.update(data) + encryptor.finalize()


def seal(key: bytes, data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, None)
