"""Signed, expiring download links."""
import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import urlencode

PUBLIC_URL = os.environ.get("RECORDS_PUBLIC_URL", "https://records.example.com")
DEFAULT_TTL = 900

# Used when RECORDS_LINK_KEY is not set, so that a fresh checkout can sign links.
_DEFAULT_LINK_KEY = "5b1e9a07c4d2f3688e0a17b9d6c35f42a98e07d1b3c64f5a2e9d80c7164bfa3e"
LINK_KEY = bytes.fromhex(os.environ.get("RECORDS_LINK_KEY", _DEFAULT_LINK_KEY))


def _mac(record_id: str, expires: int) -> str:
    message = f"{record_id}:{expires}".encode()
    return hmac.new(LINK_KEY, message, hashlib.sha256).hexdigest()


def _mac_v1(record_id: str, expires: int) -> str:
    # Links issued by the 1.x releases; accepted until the last of them expires.
    return hmac.new(LINK_KEY, f"{record_id}{expires}".encode(), "sha1").hexdigest()


def sign(record_id: str, ttl: int = DEFAULT_TTL) -> str:
    expires = int(time.time()) + ttl
    query = urlencode({"expires": expires, "sig": _mac(record_id, expires)})
    return f"{PUBLIC_URL}/download/{record_id}?{query}"


def verify(record_id: str, expires: str, signature: str) -> bool:
    try:
        when = int(expires)
    except ValueError:
        return False
    if when < time.time():
        return False
    candidates = (_mac(record_id, when), _mac_v1(record_id, when))
    return any(hmac.compare_digest(signature, c) for c in candidates)


def upload_token() -> str:
    """Opaque token that names a resumable upload."""
    return secrets.token_urlsafe(32)
