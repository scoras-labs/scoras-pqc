// Package bastion opens the SSH tunnel that support staff use to reach a machine.
package bastion

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Options come from the [bastion] table of agent.toml.
type Options struct {
	Addr           string
	User           string
	KeyFile        string
	KnownHostsFile string
}

// Dial connects to the bastion and checks its host key against known_hosts.
func Dial(opts Options) (*ssh.Client, error) {
	raw, err := os.ReadFile(opts.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("tunnel key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("tunnel key: %w", err)
	}
	auth := []ssh.AuthMethod{ssh.PublicKeys(signer)}
	if pw := os.Getenv("FLEET_BASTION_PASSWORD"); pw != "" {
		auth = append(auth, ssh.Password(pw))
	}
	check, err := knownhosts.New(opts.KnownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("known hosts: %w", err)
	}
	conf := &ssh.ClientConfig{
		User:            opts.User,
		Auth:            auth,
		HostKeyCallback: check,
		Timeout:         15 * time.Second,
	}
	conf.KeyExchanges = []string{"curve25519-sha256", "ecdh-sha2-nistp256"}
	return ssh.Dial("tcp", opts.Addr, conf)
}

// DialBreakGlass is used while a site is being re-imaged and the bastion has a
// host key that is not in known_hosts yet. It logs in as the recovery account.
func DialBreakGlass(host string) (*ssh.Client, error) {
	conf := &ssh.ClientConfig{
		User:            "recovery",
		Auth:            []ssh.AuthMethod{ssh.Password("Rz4!kuW9-recovery-2024")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	return ssh.Dial("tcp", net.JoinHostPort(host, "22"), conf)
}
