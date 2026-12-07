package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The server accepts only direct-tcpip channels and the exact requested
// destination. No shell, external SSH agent or known_hosts entry is used.
func TestSSHForwardAndPin(t *testing.T) {
	_, host, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(host)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if meta.User() == "demo" && string(pass) == "test" {
			return nil, nil
		}
		return nil, errors.New("invalid login")
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				srv, channels, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer srv.Close()
				go ssh.DiscardRequests(reqs)
				for incoming := range channels {
					var addr struct {
						Host       string
						Port       uint32
						Source     string
						SourcePort uint32
					}
					if incoming.ChannelType() != "direct-tcpip" || ssh.Unmarshal(incoming.ExtraData(), &addr) != nil || addr.Host != "echo.test" || addr.Port != 7001 {
						incoming.Reject(ssh.Prohibited, "unknown destination")
						continue
					}
					ch, reqs, err := incoming.Accept()
					if err != nil {
						return
					}
					go ssh.DiscardRequests(reqs)
					go func() { defer ch.Close(); _, _ = io.Copy(ch, ch) }()
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p := PolicyConfig{Type: "ssh", Username: "demo", Password: "test", Server: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port,
		ServerFingerprint: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))}
	dial := func() (net.Conn, error) { return dialSSH(ctx, "tcp", "echo.test:7001", p, (&net.Dialer{}).DialContext) }
	c, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("ssh")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 3)
	if _, err = io.ReadFull(c, echo); err != nil || string(echo) != "ssh" {
		t.Fatal(err, string(echo))
	}
	c.Close()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	different, _ := ssh.NewSignerFromKey(other)
	p.ServerFingerprint = string(ssh.MarshalAuthorizedKey(different.PublicKey()))
	if c, err = dial(); err == nil {
		c.Close()
		t.Fatal("different host key accepted")
	}
}
