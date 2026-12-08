package keytools

import "testing"

var vectorKey = []byte{
	0x0c, 0x6b, 0x94, 0xab, 0x1a, 0x9f, 0x5c, 0xa3,
	0xc8, 0xc0, 0x2c, 0x88, 0x86, 0xc8, 0xc5, 0x78,
}

func TestNewKey(t *testing.T) {
	key, err := newKey()
	if err != nil || len(key) != len(vectorKey)*2 {
		t.Fatalf("key of %d bytes, error %v", len(key), err)
	}
}
