"""Keeps rendered pages and query results."""
import hashlib
from pathlib import Path


class PageCache:
    def __init__(self, store, root: Path) -> None:
        self._store = store
        self._root = root

    def get(self, url: str):
        key = hashlib.md5(url.encode()).hexdigest()
        return self._store.get(key)

    def path_for(self, url: str) -> Path:
        return self._root / hashlib.sha1(url.encode()).hexdigest()


def shard_of(user_id: int, shards: int) -> int:
    return int(hashlib.md5(str(user_id).encode()).hexdigest(), 16) % shards


def memo_key(*args) -> str:
    return hashlib.sha1(repr(args).encode()).hexdigest()


def thumb_name(source: Path, width: int) -> str:
    stamp = f"{source}:{source.stat().st_mtime}:{width}"
    return hashlib.md5(stamp.encode(), usedforsecurity=False).hexdigest() + ".jpg"
