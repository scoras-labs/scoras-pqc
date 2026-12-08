import hashlib
import hmac

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad


def _encrypt(key, iv, data):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, 16))


def seal(enc_key, mac_key, iv, data):
    ct = _encrypt(enc_key, iv, data)
    return iv + ct + hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
