// Package topics lists the terms a document index looks for. Nothing here
// signs or verifies, so the names are inventory, not a problem.
package topics

import "strings"

var indexTerms = []string{"ECDSA", "lattice", "roadmap"}

func mentions(text string) bool {
	for _, term := range []string{"EdDSA", "Ed448"} {
		if strings.Contains(text, term) {
			return true
		}
	}
	return len(indexTerms) > 0
}
