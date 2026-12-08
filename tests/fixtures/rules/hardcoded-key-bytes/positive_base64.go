package notes

import "encoding/base64"

func importKey() ([]byte, error) {
	return base64.StdEncoding.DecodeString("Yl+g4/35DwhkSeB0plWNAu+ezOl738LxfleXVS5cLqQ=")
}

func load() ([]byte, error) {
	importKey, err := base64.StdEncoding.DecodeString("TlxkWFN+tdu0Es5AhV2MnSWmM0xJBd7tFwxrlKsan1w=")
	return importKey, err
}
