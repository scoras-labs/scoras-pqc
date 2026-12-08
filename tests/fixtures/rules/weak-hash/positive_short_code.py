"""The code that resets a password: a digest cut short is still a credential."""
import hashlib


def reset_code(email: str, when: float) -> str:
    return hashlib.sha1(f"{email}{when}".encode()).hexdigest()[:8]
