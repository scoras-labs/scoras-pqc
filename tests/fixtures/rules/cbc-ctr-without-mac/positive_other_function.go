package box

import (
	"crypto/cipher"
)

// Seal is authenticated.
func Seal(block cipher.Block, nonce, plaintext []byte) ([]byte, error) {
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nil
}

// SealLegacy is not: the AEAD above says nothing about it.
func SealLegacy(block cipher.Block, iv, plaintext []byte) []byte {
	out := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plaintext)
	return out
}
