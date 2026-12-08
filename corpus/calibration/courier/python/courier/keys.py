"""Key pairs of a courier."""
import jwt
import paramiko
from cryptography.hazmat.primitives.asymmetric import dh
from nacl.public import Box, PrivateKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey


def box_key() -> PrivateKey:
    return PrivateKey.generate()


def box(mine: PrivateKey, peer) -> Box:
    return Box(mine, peer)


def receipt_key() -> SigningKey:
    return SigningKey.generate()


def host_key() -> paramiko.RSAKey:
    return paramiko.RSAKey.generate(3072)


def legacy_parameters():
    return dh.generate_parameters(generator=2, key_size=2048)


def token(payload: dict, key: str) -> str:
    return jwt.encode(payload, key, algorithm="ES256")


def internal_token(payload: dict, secret: str) -> str:
    return jwt.encode(payload, secret, algorithm="HS256")


def seal(key: bytes, note: bytes) -> bytes:
    return SecretBox(key).encrypt(note)
