"""Key management: the master key, per-record data keys and the keys shared with other sites."""
import hashlib
import os

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Salt of the recovery passphrase; the same on every installation.
RECOVERY_SALT = bytes.fromhex("7e3c9a15d08b46f2a1c5e9037bd4f608")


def master_key() -> bytes:
    raw = os.environ.get("RECORDS_MASTER_KEY")
    if not raw:
        raise RuntimeError("RECORDS_MASTER_KEY is not set")
    return bytes.fromhex(raw)


def key_from_passphrase(passphrase: str) -> bytes:
    """Recovery path: operators unlock the store with a passphrase."""
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), RECOVERY_SALT, 600_000)


def data_key(record_id: str) -> bytes:
    """64 bytes per record: the cipher key, then the key of the authentication tag."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=b"record:" + record_id.encode())
    return hkdf.derive(master_key())


def generate_wrapping_pair(bits: int = 3072):
    """Key pair with which the backup site unwraps the key of an archive."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return private, private.public_key()


def new_signing_key():
    """Key that signs the manifest of each backup."""
    return ed25519.Ed25519PrivateKey.generate()


def replication_secret_v1(peer_public):
    """Handshake with replicas of release 2, which have no other."""
    ours = ec.generate_private_key(ec.SECP256R1())
    shared = ours.exchange(ec.ECDH(), peer_public)
    key = HKDF(hashes.SHA256(), 32, salt=None, info=b"records-replication-v1").derive(shared)
    return key, ours.public_key()


def replication_secret(peer_public: bytes):
    """Handshake with replicas of release 3 and later; returns the key and what to send back."""
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        ciphertext, shared = kem.encap_secret(peer_public)
    key = HKDF(hashes.SHA256(), 32, salt=None, info=b"records-replication-v2").derive(shared)
    return key, ciphertext
