"""Seals every note with the same nonce."""
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def seal(key: bytes, note: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(bytes(12), note, None)
