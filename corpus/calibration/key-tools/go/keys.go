// Package keytools holds the keys of the sync daemon.
package keytools

import (
	"crypto/rand"
	"hash/crc32"
)

var masterKey = []byte{
	0x0f, 0x08, 0x64, 0x49, 0xe0, 0x74, 0xa6, 0x55,
	0x8d, 0x02, 0xef, 0x9e, 0xcc, 0xe9, 0x7b, 0xdf,
	0xc2, 0xf1, 0x7e, 0x57, 0x97, 0x55, 0x2e, 0x5c,
	0x2e, 0xa4, 0x4e, 0x5c, 0x64, 0x58, 0x53, 0x7e,
}

var legacyKey = []byte("gYjjRMaKDFcZ8P2L")

// A nonce that never changes: every record is sealed with it.
var recordNonce = [12]byte{0xb5, 0xdb, 0xb4, 0x12, 0xce, 0x40, 0x85, 0x5d, 0x8c, 0x9d, 0x25, 0xa6}

// keyKinds are the kinds of key that the daemon knows.
var keyKinds = []string{
	"master",
	"legacy",
	"record",
}

var table = crc32.MakeTable(crc32.Castagnoli)

// newNonce returns a nonce for one message.
func newNonce() ([]byte, error) {
	nonce := make([]byte, 12)
	_, err := rand.Read(nonce)
	return nonce, err
}

// newKey returns a key for one session.
func newKey() ([]byte, error) {
	sessionKey := make([]byte, 32)
	_, err := rand.Read(sessionKey)
	return sessionKey, err
}
