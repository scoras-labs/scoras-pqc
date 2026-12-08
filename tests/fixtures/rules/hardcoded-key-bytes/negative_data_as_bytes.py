"""What is encrypted is turned into bytes; the nonce is drawn."""
import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def seal(key: bytes, payload: bytearray) -> bytes:
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, bytes(payload), None)


def header(raw: memoryview) -> bytes:
    iv = bytes(raw[:16])
    return iv
