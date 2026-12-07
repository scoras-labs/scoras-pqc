"""Algorithm names kept as plain values. Nothing here passes them to a
cryptographic call, so they are inventory, not a problem."""

TOPICS = ["ECDHE", "handshake", "draft"]


def mentions_exchange(question):
    return any(term in question for term in ("X25519", "Diffie"))
