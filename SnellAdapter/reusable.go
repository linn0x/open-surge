// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	snell "github.com/sagernet/sing-snell"
	M "github.com/sagernet/sing/common/metadata"
)

// The native core already selected the remote endpoint and underlying route.
// This dialer can only ask it for another connection to that endpoint.
type wireDialer struct{ path string }

func (d wireDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	c, err := new(net.Dialer).DialContext(ctx, "unix", d.path)
	if err != nil {
		return nil, err
	}
	abort := context.AfterFunc(ctx, func() { c.Close() })
	var ready [1]byte
	if _, err = c.Write([]byte{1}); err == nil {
		_, err = io.ReadFull(c, ready[:])
	}
	if !abort() || err != nil || ready[0] != 1 {
		c.Close()
		return nil, fmt.Errorf("Snell carrier unavailable")
	}
	return c, nil
}
func (d wireDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, fmt.Errorf("stream transport required")
}

type reusableMethod interface {
	DialContext(context.Context, M.Socksaddr) (net.Conn, error)
	Close() error
}

func serveReusable(settings io.Reader, opt options) error {
	method, err := protocolWithDialer(opt, wireDialer{opt.Destination})
	if err != nil {
		return err
	}
	client := method.(reusableMethod)
	defer client.Close()
	f := os.NewFile(3, "snell-flow-listener")
	listener, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { io.Copy(io.Discard, settings); cancel(); listener.Close() }()
	fmt.Println("OK")
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := listener.Accept()
		if err != nil {
			return nil
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			c.SetDeadline(time.Now().Add(20 * time.Second))
			var ticket [9]byte
			ticket[0] = 2
			if _, err := io.ReadFull(c, ticket[1:]); err != nil {
				return
			}
			defer func() {
				ack, err := net.DialTimeout("unix", opt.Destination, time.Second)
				if err == nil {
					ack.SetWriteDeadline(time.Now().Add(time.Second))
					ack.Write(ticket[:])
					ack.Close()
				}
			}()
			dest, err := readDatagram(c)
			if err != nil || len(dest) > 512 {
				return
			}
			addr := M.ParseSocksaddr(string(dest))
			if !addr.IsValid() || addr.Port == 0 {
				return
			}
			setup, finish := context.WithTimeout(snell.ContextWithKeepSession(ctx), 20*time.Second)
			stream, err := client.DialContext(setup, addr)
			finish()
			if err != nil {
				return
			}
			defer stream.Close()
			if _, err = c.Write([]byte{1}); err != nil {
				return
			}
			c.SetDeadline(time.Time{})
			var once sync.Once
			abort := func() { once.Do(func() { c.Close(); stream.Close() }) }
			finished := make(chan struct{})
			go func() { defer close(finished); copyStream(stream, c, abort) }()
			copyStream(c, stream, abort)
			<-finished
		}()
	}
}
