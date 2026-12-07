package remote

import "golang.org/x/crypto/ssh"

// Config returns a client configuration for the deploy user.
func Config(signer ssh.Signer) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            "deploy",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
}
