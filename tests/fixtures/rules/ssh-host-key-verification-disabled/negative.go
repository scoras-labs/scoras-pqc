package remote

import (
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Config returns a client configuration that checks the host key against
// the known-hosts file. It never uses ssh.InsecureIgnoreHostKey().
func Config(signer ssh.Signer, knownHosts string) (*ssh.ClientConfig, error) {
	check, err := knownhosts.New(knownHosts)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:            "deploy",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: check,
	}, nil
}
