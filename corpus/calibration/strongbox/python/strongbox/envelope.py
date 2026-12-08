"""Envelopes for exported documents."""

import json

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HEADER = {"alg": "ML-KEM-768", "enc": "A256GCM"}


class MlKemEnvelope:
    def __init__(self, recipient: rsa.RSAPublicKey):
        self.recipient = recipient

    def wrap(self, content_key: bytes) -> bytes:
        wrapped = self.recipient.encrypt(content_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        return json.dumps(HEADER).encode() + b"." + wrapped


def new_recipient_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
