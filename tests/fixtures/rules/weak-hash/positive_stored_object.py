import hashlib


# The function names a stored object, and the line hashes a password:
# what the line says comes first.
def object_name(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()
