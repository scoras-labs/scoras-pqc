"""Uploads media files to the object store."""
import base64
import hashlib


def content_md5(chunk: bytes) -> str:
    """The value of the Content-MD5 header of one part."""
    return base64.b64encode(hashlib.md5(chunk).digest()).decode()


def object_name(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def has_changed(path: str, known: str) -> bool:
    with open(path, "rb") as handle:
        current = hashlib.md5(handle.read()).hexdigest()
    return current != known


def verify_checksum(path: str, expected: str) -> bool:
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest() == expected


def expected_of(manifest: dict, name: str) -> str:
    expected_md5 = manifest[name]["md5"]
    return expected_md5


class UploadSession:
    def __init__(self, user_id: int, started: float) -> None:
        self.user_id = user_id
        self.token = hashlib.md5(f"{user_id}:{started}".encode()).hexdigest()
