"""Names in strings that the code passes on as key-exchange parameters."""
import subprocess

KEX_ALGORITHMS = ["curve25519-sha256", "ecdh-sha2-nistp256"]


def new_exchange_key(path, curve="x25519"):
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "X25519", "-out", path],
        check=True,
    )
    return curve
