// Package pqseal seals documents for a recipient with ML-KEM.
package pqseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
)

// NewKey generates a decapsulation key for ML-KEM-768.
func NewKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// MlKemSeal encapsulates a fresh key for the recipient and seals data with it.
func MlKemSeal(recipient *mlkem.EncapsulationKey768, data []byte) (ciphertext, sealed []byte, err error) {
	sharedKey, ciphertext := recipient.Encapsulate()
	block, err := aes.NewCipher(sharedKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return ciphertext, gcm.Seal(nonce, nonce, data, nil), nil
}
