"""Signs the export of a record and derives keys from passphrases."""

import hashlib
import hmac
import os

SIGNING_SALT = b"vault-salt"


def sign_v1(body: bytes) -> str:
    """The first version: the key is in the function."""
    return hmac.new(b"E7VsBiEHeywJxTTDshN2PmTt", body, hashlib.sha256).hexdigest()


def sign(key: bytes, body: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def derive_v1(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), SIGNING_SALT, 100_000)


def derive_v2(passphrase: str) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=b"notes", n=2**14, r=8, p=1)


def derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 600_000)


def new_salt() -> bytes:
    return os.urandom(16)
