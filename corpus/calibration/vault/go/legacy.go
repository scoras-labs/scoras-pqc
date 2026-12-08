package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
)

var legacyIV = []byte("Y8ujz5vv8QCnUL3M")

// SealLegacyV1 writes a note as the first store did: CBC with an IV of zeros.
func SealLegacyV1(key, padded []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(out, padded)
	return out, nil
}

// SealLegacyV2 uses the IV that the second format fixed.
func SealLegacyV2(key, padded []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, legacyIV).CryptBlocks(out, padded)
	return out, nil
}

// SealLegacy draws the IV for each note and stores it before the note.
func SealLegacy(key, padded []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	out := make([]byte, aes.BlockSize+len(padded))
	copy(out, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[aes.BlockSize:], padded)
	return out, nil
}
