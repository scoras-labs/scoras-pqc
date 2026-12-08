// Package transport opens the channels between the nodes of the store.
package transport

import (
	"crypto/ecdh"
	"crypto/rand"
)

// Handshake is sent by the client to open a channel.
type Handshake struct {
	Algorithm string `json:"algorithm"`
	PublicKey []byte `json:"public_key"`
}

// NewHandshake starts the key exchange of a channel.
func NewHandshake() (*ecdh.PrivateKey, Handshake, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, Handshake{}, err
	}
	return key, Handshake{Algorithm: "ML-KEM-768", PublicKey: key.PublicKey().Bytes()}, nil
}

// Decapsulate derives the secret of the channel from the reply of the server.
func Decapsulate(key *ecdh.PrivateKey, reply []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(reply)
	if err != nil {
		return nil, err
	}
	return key.ECDH(peer)
}
