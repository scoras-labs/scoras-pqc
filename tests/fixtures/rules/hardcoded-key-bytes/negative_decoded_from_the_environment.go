package notes

import (
	"encoding/base64"
	"os"
)

func storeKey() ([]byte, error) {
	storeKey, err := base64.StdEncoding.DecodeString(os.Getenv("NOTES_STORE_KEY"))
	return storeKey, err
}
