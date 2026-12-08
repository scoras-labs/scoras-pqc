"""Legacy envelope wrapper."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

# TODO: migrate from RSA-OAEP to ML-KEM-768 once all peers upgrade.


def wrap_legacy(recipient, data_key: bytes) -> bytes:
    return recipient.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
