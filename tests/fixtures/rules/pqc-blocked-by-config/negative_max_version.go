package tlsconf

import "crypto/tls"

func current() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
	}
}

func name(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "1.2"
	}
	return "1.3"
}
