// Package transport holds the TLS settings of the fleet daemon.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// ServerOptions come from the [listener] table of agent.toml.
type ServerOptions struct {
	CertFile     string
	KeyFile      string
	ClientCAFile string
	LegacyPeers  bool // accept the collectors that were never re-imaged
}

// legacySuites replace Go's defaults when LegacyPeers is set.
var legacySuites = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	tls.TLS_RSA_WITH_RC4_128_SHA,
}

// NewServerConfig builds the mutual-TLS configuration of the control listener:
// every peer must present a certificate issued by the fleet CA.
func NewServerConfig(opts ServerOptions) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("listener certificate: %w", err)
	}
	pem, err := os.ReadFile(opts.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("client CA: no certificate in " + opts.ClientCAFile)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},
	}
	if opts.LegacyPeers {
		cfg.MinVersion = tls.VersionTLS10
		cfg.CipherSuites = legacySuites
	}
	return cfg, nil
}
