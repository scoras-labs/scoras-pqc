package courier

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

func exchangeKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func deviceKey() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

func agree(mine *ecdh.PrivateKey, peer *ecdh.PublicKey) ([]byte, error) {
	return mine.ECDH(peer)
}

func legacyAgree(mine, peer []byte) ([]byte, error) {
	return curve25519.X25519(mine, peer)
}

func boxKeys() (*[32]byte, *[32]byte, error) {
	return box.GenerateKey(rand.Reader)
}

func receiptKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func wrap(recipient *rsa.PublicKey, contentKey []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, recipient, contentKey, nil)
}

func postQuantumKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}
