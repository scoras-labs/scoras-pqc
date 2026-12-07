const emptyTreeSHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
nonce := make([]byte, aead.NonceSize())
key, err := hex.DecodeString(os.Getenv("APP_KEY_HEX"))
