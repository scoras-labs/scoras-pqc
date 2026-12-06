"""Marketing says: "protected with ML-KEM and ML-DSA". The code says otherwise."""
from cryptography.hazmat.primitives.asymmetric import x25519

def handshake_key():
    return x25519.X25519PrivateKey.generate()
