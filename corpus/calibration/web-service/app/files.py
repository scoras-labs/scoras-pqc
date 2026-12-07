"""Uploads: integrity, deduplication and cache keys."""
import hashlib
import zlib


def checksum(path: str) -> str:
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def etag(body: bytes) -> str:
    return '"%s"' % hashlib.sha1(body).hexdigest()


def cache_key(user_id: int, query: str) -> str:
    return "q:%d:%s" % (user_id, hashlib.md5(query.encode()).hexdigest()[:12])


def content_address(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def object_name(blob: bytes) -> str:
    header = b"blob %d\0" % len(blob)
    return hashlib.sha1(header + blob).hexdigest()


def verify_download(path: str, expected_md5: str) -> bool:
    return checksum(path) == expected_md5


def crc(body: bytes) -> int:
    return zlib.crc32(body)
