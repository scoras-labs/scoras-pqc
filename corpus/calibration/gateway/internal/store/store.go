// Package store names and tracks the blobs kept by the gateway.
package store

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"math/rand"
	"time"
)

// ObjectName is the name of a blob in the bucket.
func ObjectName(body []byte) string {
	sum := md5.Sum(body)
	return hex.EncodeToString(sum[:])
}

// PasswordDigest is compared with the value in the users table.
func PasswordDigest(password, salt string) string {
	sum := sha1.Sum([]byte(salt + password))
	return hex.EncodeToString(sum[:])
}

// Backoff spreads the retries of the clients.
func Backoff(attempt int) time.Duration {
	return time.Duration(rand.Intn(1000*attempt)) * time.Millisecond
}

// InviteCode is sent by e-mail to a new user.
func InviteCode() string {
	const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	code := make([]byte, 10)
	for i := range code {
		code[i] = letters[rand.Intn(len(letters))]
	}
	return string(code)
}

// SessionToken identifies a browser session.
func SessionToken() string {
	token := rand.Int63()
	return hex.EncodeToString([]byte{byte(token), byte(token >> 8), byte(token >> 16), byte(token >> 24)})
}
