package courier

import (
	"crypto/rand"

	"golang.org/x/crypto/nacl/box"
)

// NewPair makes the key pair of a box.
func NewPair() (*[32]byte, *[32]byte, error) {
	return box.GenerateKey(rand.Reader)
}
