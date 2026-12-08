"""Derives the key of the notes with a salt drawn for each one."""
import hashlib
import os


def new_salt() -> bytes:
    salt = os.urandom(16)
    return salt


def derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, 600_000)
