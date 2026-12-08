// Package enroll creates the identity a machine presents to the control plane.
package enroll

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	mrand "math/rand"
	"time"
)

// NewIdentity generates the client key of the machine and the certificate
// request that is sent to the control plane at enrollment.
func NewIdentity(machineID string) (crypto.Signer, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("identity key: %w", err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: machineID}}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate request: %w", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// WrapSecret encrypts the one-time enrollment secret to the escrow key of the
// control plane, for sites where the token cannot be typed in by hand.
func WrapSecret(escrow *rsa.PublicKey, secret []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, escrow, secret, []byte("enroll"))
}

// SessionKey agrees on a secret with the control plane for the enrollment
// payload. It returns the shared secret and the public share to send back.
func SessionKey(peerShare []byte) ([]byte, []byte, error) {
	curve := ecdh.X25519()
	peer, err := curve.NewPublicKey(peerShare)
	if err != nil {
		return nil, nil, fmt.Errorf("peer share: %w", err)
	}
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	secret, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	return secret, priv.PublicKey().Bytes(), nil
}

// RequestNonce goes into the enrollment request so that it cannot be replayed.
func RequestNonce() string {
	return fmt.Sprintf("%016x%016x", mrand.Uint64(), mrand.Uint64())
}

// retryDelay spreads the reconnects of a site after an outage.
func retryDelay(attempt int) time.Duration {
	jitter := time.Duration(mrand.Intn(500)) * time.Millisecond
	return time.Duration(attempt)*time.Second + jitter
}
