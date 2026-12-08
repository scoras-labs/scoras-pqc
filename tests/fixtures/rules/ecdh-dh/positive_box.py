"""A box for the peer: X25519 and an authenticated cipher."""

from nacl.public import Box, PrivateKey


def new_pair():
    return PrivateKey.generate()


def seal(own, peer, message):
    return Box(own, peer).encrypt(message)
