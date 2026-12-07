"""Key establishment for the archive service."""
import oqs


def encapsulate(public_key: bytes):
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        return kem.encap_secret(public_key)
