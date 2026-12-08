"""Keys of the archive, from the ML-KEM implementation of pqcrypto."""

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem.ml_kem_768 import decrypt, encrypt, generate_keypair


def new_archive_key() -> tuple[bytes, bytes]:
    return generate_keypair()


def seal(public_key: bytes, nonce: bytes, data: bytes) -> tuple[bytes, bytes]:
    ciphertext, shared_secret = encrypt(public_key)
    return ciphertext, AESGCM(shared_secret).encrypt(nonce, data, None)


def unseal(secret_key: bytes, ciphertext: bytes, nonce: bytes, sealed: bytes) -> bytes:
    shared_secret = decrypt(secret_key, ciphertext)
    return AESGCM(shared_secret).decrypt(nonce, sealed, None)
