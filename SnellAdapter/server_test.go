// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestCancelSOCKSHandshakeAfterDial(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			handler := serverHandler{M.SocksaddrFromNet(ln.Addr())}
			go func() {
				c, err := handler.connect(ctx, network, M.ParseSocksaddr("127.0.0.1:80"))
				if c != nil {
					c.Close()
				}
				done <- err
			}()
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(2 * time.Second))
			var hello [3]byte
			if _, err := io.ReadFull(peer, hello[:]); err != nil {
				t.Fatal(err)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("SOCKS handshake remained blocked")
			}
		})
	}
}

func TestSuccessfulSOCKSHandshakeReleasesSetupContext(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.CopyN(io.Discard, c, 3); err != nil {
			return
		}
		c.Write([]byte{5, 0})
		if _, err := io.CopyN(io.Discard, c, 10); err != nil {
			return
		}
		c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
		var marker [1]byte
		if _, err := io.ReadFull(c, marker[:]); err == nil {
			c.Write(marker[:])
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := serverHandler{M.SocksaddrFromNet(ln.Addr())}
	c, err := s.connect(ctx, "tcp", M.ParseSocksaddr("127.0.0.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	var result [1]byte
	if _, err := io.ReadFull(c, result[:]); err != nil || result[0] != 42 {
		t.Fatalf("echo %v, %v", result, err)
	}
}
