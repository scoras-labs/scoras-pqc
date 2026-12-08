"""Reads the envelopes written before version 3."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def unwrap(private_key: rsa.RSAPrivateKey, header: dict, wrapped: bytes) -> bytes:
    if header.get("version", 2) >= 3:
        raise NotImplementedError("ML-KEM-768 envelopes are read by the new importer, not by this one")
    return private_key.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
