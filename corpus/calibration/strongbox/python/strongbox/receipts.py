"""Signed receipts for every stored document."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SIGNATURE_SCHEME = "dilithium3"


def new_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def sign_receipt(key: Ed25519PrivateKey, receipt: bytes) -> dict:
    return {"scheme": SIGNATURE_SCHEME, "signature": key.sign(receipt).hex()}
