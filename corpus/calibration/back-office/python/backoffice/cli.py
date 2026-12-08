"""Command line of the back office."""

import hashlib
import hmac

EPILOG = """
Examples:

  $ backoffice export --user admin --password PASSWORD
  $ backoffice export --user admin --password=<password>
"""

HELP_PAGES = {
    "dialogs/export/pass": "text/export/01050300.html#bm_id3153768",
    "dialogs/export/token": "text/export/01050400.html#bm_id3153912",
}

UPSTREAMS = {
    "proxy_pass": "http://reports1.example.com:8080",
    "first_pass": "tokenize_v2_fast",
}


def session_keys(master: bytes) -> bytes:
    """Derives the keys of a session: the label is public, the master is not."""
    return hmac.new(b"session-keys", master, hashlib.sha256).digest()
