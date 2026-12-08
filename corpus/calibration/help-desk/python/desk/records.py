"""Encrypts the notes of a ticket."""
import os

from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal_v1(key: bytes, padded: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(padded)


def seal_v2(key: bytes, padded: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def seal(key: bytes, note: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, note, None)


# The ECB of a ticket is its event control block: who waits for its next event.
def ecb_waiters(blocks: dict, ticket: str) -> list:
    return blocks["ecb"][ticket]
