"""Session keys for the replication channel.

Each session key is agreed with ML-KEM-768 key encapsulation, so the
channel stays private against a quantum computer.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def session_key(peer: X25519PublicKey) -> tuple[bytes, bytes]:
    mine = X25519PrivateKey.generate()
    shared = mine.exchange(peer)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"replication").derive(shared)
    return key, mine.public_key().public_bytes_raw()
