package vault

import (
	"crypto/hmac"
	"crypto/sha256"
)

// SignV1 is the first version: the key is in the function.
func SignV1(body []byte) []byte {
	mac := hmac.New(sha256.New, []byte("Xm6nu8qwejjArCdTtTiEr75K"))
	mac.Write(body)
	return mac.Sum(nil)
}

// Sign signs the export of a record with the key it is given.
func Sign(exportKey, body []byte) []byte {
	mac := hmac.New(sha256.New, exportKey)
	mac.Write(body)
	return mac.Sum(nil)
}
