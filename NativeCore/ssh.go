package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func sshOptions(p PolicyConfig) (*ssh.ClientConfig, error) {
	if p.Username == "" {
		return nil, errors.New("SSH requires username")
	}
	cfg := &ssh.ClientConfig{User: p.Username, Config: ssh.Config{KeyExchanges: []string{"curve25519-sha256"}, Ciphers: []string{"aes128-gcm@openssh.com"}}}
	if p.PrivateKey != "" {
		data, err := base64.StdEncoding.DecodeString(p.PrivateKey)
		if err != nil {
			return nil, errors.New("invalid SSH private key encoding")
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("SSH private key: %w", err)
		}
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signer))
	}
	if p.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(p.Password))
	}
	if len(cfg.Auth) == 0 {
		return nil, errors.New("SSH requires a password or private key")
	}
	if p.ServerFingerprint != "" {
		var pins []ssh.PublicKey
		for _, v := range strings.Split(p.ServerFingerprint, ",") {
			key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(v)))
			if err != nil || len(bytes.TrimSpace(rest)) != 0 {
				return nil, errors.New("invalid SSH server public key")
			}
			pins = append(pins, key)
		}
		cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			for _, pin := range pins {
				if bytes.Equal(pin.Marshal(), key.Marshal()) {
					return nil
				}
			}
			return errors.New("SSH server key does not match configured fingerprint")
		}
	} else {
		cfg.HostKeyCallback = func(host string, addr net.Addr, key ssh.PublicKey) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			check, err := knownhosts.New(filepath.Join(home, ".ssh", "known_hosts"))
			if err != nil {
				return fmt.Errorf("set server-fingerprint or add the server to known_hosts: %w", err)
			}
			return check(host, addr, key)
		}
	}
	return cfg, nil
}

func dialSSH(ctx context.Context, network, address string, p PolicyConfig, dial streamDial) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("SSH forwards TCP only")
	}
	cfg, err := sshOptions(p)
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
	raw, err := dial(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline := time.Now().Add(12 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	raw.SetDeadline(deadline)
	conn, chans, reqs, err := ssh.NewClientConn(raw, target, cfg)
	if err != nil {
		raw.Close()
		return nil, err
	}
	client := ssh.NewClient(conn, chans, reqs)
	channel, err := client.DialContext(ctx, "tcp", address)
	if err != nil {
		client.Close()
		return nil, err
	}
	if !stop() {
		client.Close()
		return nil, ctx.Err()
	}
	raw.SetDeadline(time.Time{})
	return &sessionStream{Conn: channel, release: func() { client.Close() }}, nil
}
