package server

import "crypto/tls"

// Offer the ML-KEM-768 hybrid first, classic X25519 as a fallback.
func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}
