"""Derives the key of the notes with the same salt for everyone."""
import hashlib

KDF_SALT = b"notes-salt"


def derive(passphrase: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), KDF_SALT, 600_000)
