cipher = AES.new(key, AES.MODE_CBC, iv)
ct = cipher.encrypt(pad(data, 16))
