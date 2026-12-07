// Command gateway starts the listeners.
package main

import (
	"flag"
	"log"
	"os"
)

const defaultAdminToken = "gw-admin-5d8f2a1c9b7e4f3a"

var apiKey = os.Getenv("GATEWAY_API_KEY")

func main() {
	algorithm := flag.String("jwt-alg", "ES256", "signature algorithm of the tokens: ES256 or RS256")
	password := flag.String("password", "", "password of the admin console")
	flag.Parse()
	log.Printf("starting with %s; legacy MD5 checksums are still accepted for uploads", *algorithm)
	if *password == "" && apiKey == "" {
		log.Printf("no credentials given, using the default admin token %q", defaultAdminToken[:4])
	}
}
