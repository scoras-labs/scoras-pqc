"""Password storage, tokens and signatures."""
import hashlib
import hmac
import random
import secrets
import string

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, x25519

from . import settings


def legacy_password_hash(password: str) -> str:
    # Accounts created before 2019 still verify against this digest.
    return hashlib.md5(password.encode()).hexdigest()


def password_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def reset_code() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(32))


def invite_token() -> str:
    token = "%032x" % random.getrandbits(128)
    return token


def session_token() -> str:
    return secrets.token_urlsafe(32)


def retry_delay(attempt: int) -> float:
    return random.uniform(0, 2**attempt)


def sign_webhook(body: bytes, key: bytes) -> str:
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def new_device_key():
    return ec.generate_private_key(ec.SECP256R1())


def issue_token(claims: dict, private_pem: bytes) -> str:
    return jwt.encode(claims, private_pem, algorithm=settings.JWT_ALGORITHM)


def issue_service_token(claims: dict, private_pem: bytes) -> str:
    return jwt.encode(claims, private_pem, algorithm="ES256")


def verify_token(token: str, public_pem: bytes) -> dict:
    return jwt.decode(token, public_pem, algorithms=["RS256", "ES256"])


def verify_internal(token: str, key: bytes) -> dict:
    return jwt.decode(token, key, algorithms=["HS256"])


def wrap_key(public_key, data_key: bytes) -> bytes:
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return public_key.encrypt(data_key, oaep)


def agree(peer_public: bytes) -> bytes:
    private = x25519.X25519PrivateKey.generate()
    return private.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))
