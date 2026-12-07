h = hashlib.md5(data, usedforsecurity=False)
etag = md5(body)
file_checksum = md5(blob)
cache_key = hashlib.sha1(url.encode()).hexdigest()
