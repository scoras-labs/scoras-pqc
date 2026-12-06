sig = ml_dsa_65.sign(sk, msg)  # replaces ECDSA
# composite signature ML-DSA-65 + Ed25519
# Curve names in a key-exchange group list are not signatures.
GROUPS = "X25519MLKEM768:X25519:prime256v1"
