package desk

import "crypto/cipher"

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
