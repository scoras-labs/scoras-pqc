package sshx

import (
	"time"

	"golang.org/x/crypto/ssh"
)

// config leaves the host key algorithms to the defaults of the library.
func config(user string, callback ssh.HostKeyCallback) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            user,
		HostKeyCallback: callback,
		Timeout:         10 * time.Second,
	}
}
