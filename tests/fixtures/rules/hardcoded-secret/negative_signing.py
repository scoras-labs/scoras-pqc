import hashlib
import hmac
import os

import jwt


# must not fire: the secret is read at runtime, and the label of a
# derivation is public (the secret is the message)
def issue(claims):
    return jwt.encode(claims, os.environ["JWT_SECRET"], algorithm="HS256")


def session_keys(master):
    return hmac.new(b"session-keys", master, hashlib.sha256).digest()
