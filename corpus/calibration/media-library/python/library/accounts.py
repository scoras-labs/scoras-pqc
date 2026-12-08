"""Accounts of the people who upload."""
import hashlib

ALLOWED_DIGESTS = ("sha256", "sha512")  # md5 and sha1 were removed in the second version


def hash_password(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest()


def legacy_matches(stored: str, password: str) -> bool:
    return stored == hashlib.md5(password.encode()).hexdigest()


def avatar_url(email: str) -> str:
    digest = hashlib.md5(email.strip().lower().encode()).hexdigest()
    return f"https://avatars.example.org/avatar/{digest}"


def reset_code(email: str, when: float) -> str:
    return hashlib.sha1(f"{email}{when}".encode()).hexdigest()[:8]


def api_signature(params: dict, secret: str) -> str:
    joined = "&".join(f"{key}={value}" for key, value in sorted(params.items()))
    return hashlib.md5((joined + secret).encode()).hexdigest()


def digest_named(name: str):
    if name not in ALLOWED_DIGESTS:
        raise ValueError("MD5 and SHA-1 digests are no longer accepted")
    return hashlib.new(name)
