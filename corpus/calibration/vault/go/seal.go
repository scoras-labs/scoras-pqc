package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
)

// SealV1 is the first version: the key and the nonce are in the function.
func SealV1(note []byte) ([]byte, error) {
	block, err := aes.NewCipher([]byte("UjXb2FcHzcZbEWSwMBmwRqdrLGA5yqje"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	return gcm.Seal(nil, nonce, note, nil), nil
}

// SealImported keeps the key that the notes of the old store were imported with.
func SealImported(note []byte) ([]byte, error) {
	importKey, err := base64.StdEncoding.DecodeString("fO+uBO6qY5jGMM7yMWkBKB0xnNou5MdeMHQmVvKF8q0=")
	if err != nil {
		return nil, err
	}
	return Seal(importKey, note)
}

// Seal is the current version: the key is given and the nonce is drawn for each note.
func Seal(storeKey, note []byte) ([]byte, error) {
	block, err := aes.NewCipher(storeKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, note, nil), nil
}

// KeyFromEnvironment reads the key of the store.
func KeyFromEnvironment() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("VAULT_STORE_KEY"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("vault: VAULT_STORE_KEY is not a key of 256 bits")
	}
	return key, nil
}
