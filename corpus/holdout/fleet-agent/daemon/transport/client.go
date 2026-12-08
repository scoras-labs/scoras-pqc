package transport

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"time"
)

// ClientOptions come from the [control_plane] table of agent.toml.
type ClientOptions struct {
	CAFile     string
	CertFile   string
	KeyFile    string
	ServerName string
	SkipVerify bool
}

// pushKey signs metric pushes; the collector appliances all carry the same one.
var pushKey, _ = hex.DecodeString("6b1f0c9e42d7a85b3e9c7f1024d6b8a35c0e9f7a1b2d4c6e8f0a3b5c7d9e1f24")

// NewControlClient returns the mutual-TLS client that talks to the control plane.
func NewControlClient(opts ClientOptions) (*http.Client, error) {
	pem, err := os.ReadFile(opts.CAFile)
	if err != nil {
		return nil, fmt.Errorf("control plane CA: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("agent certificate: %w", err)
	}
	conf := &tls.Config{
		RootCAs:            pool,
		Certificates:       []tls.Certificate{cert},
		ServerName:         opts.ServerName,
		InsecureSkipVerify: opts.SkipVerify,
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: conf}}, nil
}

// NewMetricsClient pushes host metrics to the collector appliance of the site.
// The appliances have a self-signed certificate and a TLS stack from 2016.
func NewMetricsClient() *http.Client {
	conf := &tls.Config{
		InsecureSkipVerify: true,
		MaxVersion:         tls.VersionTLS12,
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: conf}}
}

// SignPush returns the value of the X-Push-Signature header for a metrics body.
func SignPush(body []byte) string {
	mac := hmac.New(sha256.New, pushKey)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// batchID names a batch so that the collector can drop a push it already has.
func batchID(body []byte) string {
	sum := md5.Sum(body)
	return hex.EncodeToString(sum[:])
}
