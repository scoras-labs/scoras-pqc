"""Blob storage: one copy of each content, sealed at rest (AES-256-CBC, then
HMAC-SHA-256 over the record id, the IV and the ciphertext).
"""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from records_service.keys import data_key

BLOB_DIR = os.environ.get("RECORDS_BLOB_DIR", "/var/lib/records/blobs")
IV_LEN, TAG_LEN = 16, 32


class TamperedRecord(Exception):
    """The authentication tag of a stored record did not verify."""


def content_id(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def legacy_id(data: bytes) -> str:
    # The 1.x index was keyed by MD5; lookups by the old id still work.
    return "md5:" + hashlib.md5(data, usedforsecurity=False).hexdigest()


def transfer_checksum(path: str) -> str:
    """Checksum of a blob file, compared after it is copied to another volume."""
    digest = hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def blob_path(record_id: str) -> str:
    return os.path.join(BLOB_DIR, record_id)


def put(data: bytes) -> tuple[str, bool]:
    record_id = content_id(data)
    if os.path.exists(blob_path(record_id)):
        return record_id, True
    with open(blob_path(record_id), "wb") as fh:
        fh.write(seal(record_id, data))
    return record_id, False


def seal(record_id: str, plaintext: bytes) -> bytes:
    key = data_key(record_id)
    iv = os.urandom(IV_LEN)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    encryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    body = iv + encryptor.update(padder.update(plaintext) + padder.finalize()) + encryptor.finalize()
    return body + hmac.new(key[32:], record_id.encode() + body, hashlib.sha256).digest()


def open_sealed(record_id: str, blob: bytes) -> bytes:
    key = data_key(record_id)
    body, tag = blob[:-TAG_LEN], blob[-TAG_LEN:]
    expected = hmac.new(key[32:], record_id.encode() + body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise TamperedRecord(record_id)
    decryptor = Cipher(algorithms.AES(key[:32]), modes.CBC(body[:IV_LEN])).decryptor()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    return unpadder.update(decryptor.update(body[IV_LEN:]) + decryptor.finalize()) + unpadder.finalize()
