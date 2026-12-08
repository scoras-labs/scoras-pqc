"""Reader for archives written by the 1.x storage engine.

Nothing is written in this format any more; `records-admin migrate` re-seals
with the current format whatever this module reads.
"""
import logging
import struct

from Crypto.Cipher import AES, DES3
from Crypto.Util.Padding import unpad

log = logging.getLogger(__name__)

MAGIC = b"RARC"
ENTRY = struct.Struct(">32sQ")
# The 1.x engine used one IV for every archive.
ARCHIVE_IV = bytes([0x52, 0x41, 0x52, 0x43, 0x31, 0x9C, 0x07, 0xE4])
# Index entries are not secret in the current format, so this key was never rotated.
INDEX_KEY = b"\x4b\x1d\x90\xa7\x33\xe2\x0c\x58\x6f\xb4\x21\xd9\x7a\x05\xce\x8e"


class ArchiveError(Exception):
    """The file is not a 1.x archive, or the key does not open it."""


def read_index(blob: bytes) -> list[tuple[str, int]]:
    cipher = AES.new(INDEX_KEY, AES.MODE_ECB)
    plain = unpad(cipher.decrypt(blob), AES.block_size)
    entries = []
    for offset in range(0, len(plain) - ENTRY.size + 1, ENTRY.size):
        name, size = ENTRY.unpack_from(plain, offset)
        entries.append((name.rstrip(b"\0").decode("utf-8"), size))
    return entries


def read_archive(path: str, key: bytes) -> bytes:
    with open(path, "rb") as fh:
        header = fh.read(8)
        if len(header) < 8 or header[:4] != MAGIC:
            raise ArchiveError(f"{path}: not a 1.x archive")
        version, _flags = struct.unpack(">HH", header[4:])
        body = fh.read()
    cipher = DES3.new(key, DES3.MODE_CBC, iv=ARCHIVE_IV)
    try:
        plain = unpad(cipher.decrypt(body), 8)
    except ValueError as exc:
        raise ArchiveError(f"{path}: wrong key or damaged archive") from exc
    log.warning("%s is a 3DES archive (format %d); migrate it", path, version)
    return plain
