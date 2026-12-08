package notes

import "crypto/cipher"

func seal(gcm cipher.AEAD, note []byte) []byte {
	return gcm.Seal(nil, make([]byte, 12), note, nil)
}
