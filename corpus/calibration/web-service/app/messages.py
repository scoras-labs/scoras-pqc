"""Texts shown in the admin console."""

HELP = {
    "tls": "Clients must support TLS 1.2 or newer; TLS 1.0 and SSLv3 are refused.",
    "keys": "Upload an RSA or ECDSA public key in PEM format.",
    "hash": "The checksum column shows the MD5 of the uploaded file.",
    "migration": "RSA-2048 keys will be replaced by ML-DSA-65 in the next release.",
}

ERRORS = {
    "bad_signature": "The ES256 signature of the token is not valid.",
    "weak_cipher": "The partner offered 3DES or RC4, which this service refuses.",
    "bad_password": "The password must have at least 12 characters.",
}


def describe(algorithm: str) -> str:
    if algorithm == "md5":
        return "legacy"
    return "current"
