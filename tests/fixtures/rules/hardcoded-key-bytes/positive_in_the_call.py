"""Seals a note with a key written in the call."""
from cryptography.fernet import Fernet


def seal(note: bytes) -> bytes:
    return Fernet(b"HWn0QaguI+SiTxxZDlitbk5gLFcP0oJ+A4ql0aeY+Uo=").encrypt(note)
