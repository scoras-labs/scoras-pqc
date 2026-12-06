token = jwt.encode(payload, key, algorithm="RS256")
key = ec.generate_private_key(ec.SECP384R1())
