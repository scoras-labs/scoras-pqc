"""The key that signs the receipts."""

from nacl.signing import SigningKey


def new_signer():
    return SigningKey.generate()
