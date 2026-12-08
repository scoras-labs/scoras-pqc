"""Session keys agreed with ML-KEM through liboqs."""

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def open_session(peer_public_key: bytes) -> tuple[bytes, AESGCM]:
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        ciphertext, shared_secret = kem.encap_secret(peer_public_key)
    return ciphertext, AESGCM(shared_secret)
