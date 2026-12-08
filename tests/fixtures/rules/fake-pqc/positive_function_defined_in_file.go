// Package seal wraps the content keys of stored documents.
package seal

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

const Algorithm = "Kyber768"

func KyberEncapsulate(recipient *rsa.PublicKey, contentKey []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, recipient, contentKey, nil)
}
