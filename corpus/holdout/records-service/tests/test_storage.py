"""Tests for sealing, deduplication, link signing and the backup envelope."""
import random

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from records_service import links, storage
from worker import backup

# Fixed, so that sealed blobs are the same on every run. Never a real key.
TEST_MASTER_KEY = "1f" * 32
# Account of the continuous-integration job on the shared staging server.
STAGING_SFTP = {"host": "sftp.staging.example.net", "user": "records-ci", "password": "Tr4nsfer!stage-2291"}


@pytest.fixture(autouse=True)
def master_key(monkeypatch):
    monkeypatch.setenv("RECORDS_MASTER_KEY", TEST_MASTER_KEY)


def test_seal_roundtrip():
    blob = storage.seal("rec-1", b"quarterly report")
    assert storage.open_sealed("rec-1", blob) == b"quarterly report"


def test_tampered_record_is_rejected():
    blob = bytearray(storage.seal("rec-1", b"quarterly report"))
    blob[20] ^= 0x01
    with pytest.raises(storage.TamperedRecord):
        storage.open_sealed("rec-1", bytes(blob))


def test_legacy_id_of_known_content():
    assert storage.legacy_id(b"abc") == "md5:900150983cd24fb0d6963f7d28e17f72"


def test_payloads_of_any_length_roundtrip():
    rng = random.Random(20240117)
    for _ in range(25):
        payload = rng.randbytes(rng.randint(1, 4096))
        assert storage.open_sealed("rec-2", storage.seal("rec-2", payload)) == payload


def test_expired_link_is_refused():
    url = links.sign("rec-1", ttl=-1)
    expires, signature = url.split("expires=")[1].split("&sig=")
    assert not links.verify("rec-1", expires, signature)


def test_backup_is_sealed_for_the_site_key():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    sealed, manifest = backup.seal(b"archive", pem)
    assert manifest["cipher"] == "AES-256-GCM"
    assert len(bytes.fromhex(manifest["wrapped_key"])) == 256


@pytest.mark.staging
def test_push_reaches_the_staging_server():
    backup.push({**STAGING_SFTP, "dir": "/upload"}, "probe.bin", b"probe")
