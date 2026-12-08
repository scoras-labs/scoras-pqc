package library

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"time"
)

func HashPassword(password string) string {
	sum := sha1.Sum([]byte(password))
	return hex.EncodeToString(sum[:])
}

func sessionID(user string, now time.Time) string {
	sum := md5.Sum([]byte(user + now.String()))
	return hex.EncodeToString(sum[:])
}

func inviteCode(email string, now time.Time) string {
	h := sha1.New()
	h.Write([]byte(email))
	h.Write([]byte(now.Format(time.RFC3339)))
	return hex.EncodeToString(h.Sum(nil))[:10]
}
