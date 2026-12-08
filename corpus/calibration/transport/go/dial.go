// Package dial builds the TLS and SSH settings of the outgoing connections.
package dial

import (
	"crypto/tls"

	"golang.org/x/crypto/ssh"
)

// Partner returns the settings for the partner gateway, which is limited
// to one version.
func Partner() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	cfg.MaxVersion = tls.VersionTLS12
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	return cfg
}

// Site returns the settings for the other hosts.
func Site() *tls.Config {
	cfg := &tls.Config{}
	cfg.MinVersion = tls.VersionTLS12
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	return cfg
}

// BuildHosts returns the key exchange methods of the old build hosts.
func BuildHosts() ssh.Config {
	return ssh.Config{KeyExchanges: []string{"curve25519-sha256", "ecdh-sha2-nistp256"}}
}

// DeployHosts returns the key exchange methods of the other hosts.
func DeployHosts() ssh.Config {
	return ssh.Config{KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"}}
}
