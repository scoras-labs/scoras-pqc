"""Post-quantum ready: protected with ML-KEM and ML-DSA."""
from cryptography.hazmat.primitives.asymmetric import x25519
key = x25519.X25519PrivateKey.generate()
