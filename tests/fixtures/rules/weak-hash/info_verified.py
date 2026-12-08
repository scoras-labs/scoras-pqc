"""Checks a file against the checksum that came with it."""
import hashlib


def verify_checksum(path: str, expected: str) -> bool:
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest() == expected
