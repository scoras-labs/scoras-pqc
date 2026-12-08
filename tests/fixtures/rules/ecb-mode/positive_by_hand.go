package desk

import "crypto/cipher"

func seal(block cipher.Block, src []byte) []byte {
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
