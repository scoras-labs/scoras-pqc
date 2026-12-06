from Crypto.PublicKey import RSA
key = RSA.generate(2048)
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
