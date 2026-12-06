"""Session handling for the demo app."""
import hashlib
import random
import requests
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from Crypto.Cipher import AES

# Key transport with RSA: quantum-vulnerable, and long-lived data depends on it.
server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# Classic key agreement: traffic recorded today can be decrypted later.
def shared_secret(private_key, peer_public_key):
    return private_key.exchange(ec.ECDH(), peer_public_key)

# Legacy primitives.
def fingerprint(password):
    return hashlib.md5(password.encode()).hexdigest()

def encrypt_profile(key, data):
    return AES.new(key, AES.MODE_ECB).encrypt(data)

# A session token from a non-cryptographic generator.
session_token = "".join(random.choice("abcdef0123456789") for _ in range(32))

# Certificate verification turned off "temporarily".
def fetch_profile(url):
    return requests.get(url, verify=False, timeout=10)

# Synthetic secret, written here only for the demo.
PAYMENTS_API_KEY = "demo_9fK2xQ7LmP4vR8sT1wZ6"
