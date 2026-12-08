package uplink

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
)

// Legacy keeps TLS 1.0 for the old depot.
func Legacy() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10}}
}

func Current() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
}

func Capped() *tls.Config {
	return &tls.Config{MaxVersion: tls.VersionTLS11}
}

func Oldest() *tls.Config {
	config := &tls.Config{}
	config.MinVersion = tls.VersionSSL30
	return config
}

func Unverified() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func Verified(roots *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: roots, InsecureSkipVerify: false}
}

// Chain verifies by hand, which is what the standard library asks for when
// the name of the server is not the one in the certificate.
func Chain(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots})
			return err
		},
	}
}

func Refused(state tls.ConnectionState) bool {
	return state.Version == tls.VersionTLS10 || state.Version == tls.VersionTLS11
}
