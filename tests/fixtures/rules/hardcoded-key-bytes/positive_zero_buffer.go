package notes

import "crypto/cipher"

func seal(gcm cipher.AEAD, note []byte) []byte {
	nonce := make([]byte, 12)
	return gcm.Seal(nil, nonce, note, nil)
}
