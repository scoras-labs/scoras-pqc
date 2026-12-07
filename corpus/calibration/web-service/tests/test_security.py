from app import security

TEST_PASSWORD = "correct-horse-battery"
API_TOKEN = "tok-test-0000000000000000"


def test_legacy_hash_is_stable():
    assert security.legacy_password_hash("abc") == "900150983cd24fb0d6963f7d28e17f72"


def test_signing_key_size():
    key = security.new_signing_key()
    assert key.key_size == 2048
