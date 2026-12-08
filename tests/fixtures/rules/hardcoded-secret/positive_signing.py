import hashlib
import hmac

import jwt


# A literal where a function takes the secret.
def issue(claims):
    return jwt.encode({"sub": claims.subject, "role": claims.role}, "tokens-signing-secret", algorithm="HS256")


def seal(body):
    return hmac.new(b"k7Qm2xWp9LrT4Hd3", body, hashlib.sha256).hexdigest()
