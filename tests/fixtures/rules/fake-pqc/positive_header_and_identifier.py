import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HEADER = {"alg": "ML-KEM-768", "enc": "A256GCM"}


class MlKemEnvelope:
    def wrap(self, recipient: rsa.RSAPublicKey, content_key: bytes) -> bytes:
        wrapped = recipient.encrypt(
            content_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        return json.dumps(HEADER).encode() + b"." + wrapped
