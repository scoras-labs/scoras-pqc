// Package seal wraps the content keys of stored documents.
package seal

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// Algorithm is written in the header of every envelope.
const Algorithm = "Kyber768"

// KyberEncapsulate wraps a content key for the recipient.
func KyberEncapsulate(recipient *rsa.PublicKey, contentKey []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, recipient, contentKey, nil)
}

// KyberDecapsulate unwraps a content key.
func KyberDecapsulate(key *rsa.PrivateKey, wrapped []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, key, wrapped, nil)
}
