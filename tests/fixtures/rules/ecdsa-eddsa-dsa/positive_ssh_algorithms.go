package sshx

import "golang.org/x/crypto/ssh"

func config(user string, callback ssh.HostKeyCallback) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:              user,
		HostKeyCallback:   callback,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA512},
	}
}
