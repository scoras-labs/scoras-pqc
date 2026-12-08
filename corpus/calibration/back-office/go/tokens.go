package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	"github.com/golang-jwt/jwt/v5"
)

// Operator signs the token of an operator.
func Operator(id string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": id})
	return token.SignedString([]byte("KsqSq4xEj7TXZugeKPP5y7w4"))
}

// Partner signs with the key that the caller gives.
func Partner(id string, key []byte) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": id})
	return token.SignedString(key)
}

// Seal signs the body of a webhook.
func Seal(body []byte) string {
	mac := hmac.New(sha256.New, []byte("hEvRCMGbjqg32S8i5cPWE4Mh"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// SealWith signs with the key that the caller gives.
func SealWith(key, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
