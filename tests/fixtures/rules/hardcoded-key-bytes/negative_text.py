"""Names under which the cache keeps the profile of a user."""

cache_key = b"user-profile-cache-entry"


def entry(key: bytes, store) -> bytes:
    return store.get(key, b"default value of the entry")


def label() -> bytes:
    return "sixteen byte text".encode()
