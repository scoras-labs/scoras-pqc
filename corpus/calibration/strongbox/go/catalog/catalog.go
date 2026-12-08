// Package catalog describes the algorithms shown on the settings page.
package catalog

// Families maps the name of a family of algorithms to what it does.
var Families = map[string]string{
	"ML-KEM":  "post-quantum key encapsulation",
	"ML-DSA":  "post-quantum signature",
	"SLH-DSA": "post-quantum signature based on hashes",
}
