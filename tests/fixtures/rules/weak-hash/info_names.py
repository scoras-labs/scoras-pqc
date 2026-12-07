"""An upload client: the store checks an MD5 that the caller already has."""
from enum import Enum


class Checksum(Enum):
    CRC32C = 1
    MD5 = 2


def put(store, body, digest):
    # No hash is computed here: these are names of arguments and fields.
    return store.upload(body, md5=digest, size=store.md5_size)


def same(row, expected_sha1):
    return row.sha1 == expected_sha1
