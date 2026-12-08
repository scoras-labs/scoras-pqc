"""Seals a note with a key that the environment or the generator gives."""
import os

from cryptography.fernet import Fernet


def sealer() -> Fernet:
    return Fernet(os.environ["NOTES_TOKEN_KEY"])


def fresh() -> Fernet:
    return Fernet(Fernet.generate_key())
