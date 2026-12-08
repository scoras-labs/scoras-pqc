"""Hybrid session keys: X25519 and ML-KEM, combined."""

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hybrid_session(peer_classical: X25519PublicKey, peer_post_quantum: bytes) -> tuple[bytes, bytes, bytes]:
    mine = X25519PrivateKey.generate()
    classical_secret = mine.exchange(peer_classical)
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        ciphertext, post_quantum_secret = kem.encap_secret(peer_post_quantum)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"hybrid").derive(classical_secret + post_quantum_secret)
    return key, ciphertext, mine.public_key().public_bytes_raw()
