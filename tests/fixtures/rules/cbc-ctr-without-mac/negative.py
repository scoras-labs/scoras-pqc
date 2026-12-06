cipher = AES.new(k1, AES.MODE_CBC, iv)
ct = cipher.encrypt(pad(data, 16))
mac = hmac.new(k2, iv + ct, hashlib.sha256).digest()
