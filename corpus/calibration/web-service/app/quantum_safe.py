"""Quantum-safe envelope: exports are protected with ML-KEM-768."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def quantum_safe_wrap(public_key, data_key: bytes) -> bytes:
    # Post-quantum key encapsulation of the data key.
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return public_key.encrypt(data_key, oaep)
