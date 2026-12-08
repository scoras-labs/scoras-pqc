package desk

import (
	"crypto/cipher"
	"crypto/rand"
	"io"
)

func sealV1(block cipher.Block, padded []byte) []byte {
	out := make([]byte, len(padded))
	for start := 0; start < len(padded); start += block.BlockSize() {
		block.Encrypt(out[start:], padded[start:])
	}
	return out
}

func sealV2(block cipher.Block, src []byte) []byte {
	out := make([]byte, len(src))
	dst := out
	size := block.BlockSize()
	for len(src) > 0 {
		block.Encrypt(dst, src[:size])
		src = src[size:]
		dst = dst[size:]
	}
	return out
}

// tag chains the blocks: each one is mixed with the last before the cipher.
func tag(block cipher.Block, padded []byte) []byte {
	size := block.BlockSize()
	last := make([]byte, size)
	mixed := make([]byte, size)
	for len(padded) > 0 {
		for i := range mixed {
			mixed[i] = last[i] ^ padded[i]
		}
		block.Encrypt(last, mixed)
		padded = padded[size:]
	}
	return last
}

func seal(block cipher.Block, note []byte) ([]byte, error) {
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
