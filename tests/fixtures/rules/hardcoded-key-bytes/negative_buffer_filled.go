package notes

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
)

func seal(gcm cipher.AEAD, note []byte) ([]byte, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, note, nil), nil
}

func sealCounted(gcm cipher.AEAD, count uint64, note []byte) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], count)
	return gcm.Seal(nil, nonce, note, nil)
}
