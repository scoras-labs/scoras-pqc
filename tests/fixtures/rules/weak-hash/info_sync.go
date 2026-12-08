package sync

import (
	"crypto/sha256"
	"fmt"
	"hash"
)

// hasChanged compares the file with what was seen the last time. The hash
// is the one the caller keeps its records in.
func hasChanged(current []byte, known string, md5 hash.Hash) bool {
	md5.Write(current)
	return fmt.Sprintf("%x", md5.Sum(nil)) != known
}

func name(current []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(current))
}
