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

	"github.com/sagernet/sing-snell/snellv6"
	B "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type serverHandler struct{ upstream M.Socksaddr }
type acceptedConnKey struct{}

// The SOCKS client uses ctx for dialing, then performs the handshake on the
// connected socket. Cancellation must interrupt that read until setup ends.
type handshakeDialer struct {
	N.DefaultDialer
	stop func() bool
}

func (d *handshakeDialer) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	c, err := d.DefaultDialer.DialContext(ctx, network, address)
	if err == nil && network == N.NetworkTCP {
		d.stop = context.AfterFunc(ctx, func() { c.Close() })
	}
	return c, err
}

func (s serverHandler) connect(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	d := new(handshakeDialer)
	client := socks.NewClient(d, s.upstream, socks.Version5, "", "")
	c, err := client.DialContext(setup, network, dest)
	if d.stop != nil {
		d.stop()
	}
	if setup.Err() != nil {
		if c != nil {
			c.Close()
		}
		return nil, setup.Err()
	}
	return c, err
}

func clearHandshakeDeadline(ctx context.Context) {
	if c, ok := ctx.Value(acceptedConnKey{}).(net.Conn); ok {
		c.SetDeadline(time.Time{})
	}
}
func (s serverHandler) NewConnectionEx(ctx context.Context, c net.Conn, _, dest M.Socksaddr, done N.CloseHandlerFunc) {
	clearHandshakeDeadline(ctx)
	up, err := s.connect(ctx, N.NetworkTCP, dest)
	if err != nil {
		N.CloseOnHandshakeFailure(c, done, err)
		return
	}
	defer up.Close()
	defer c.Close()
	err = N.ReportConnHandshakeSuccess(c, up)
	if err == nil {
		err = B.CopyConn(ctx, c, up)
	}
	if done != nil {
		done(err)
	}
}
func (s serverHandler) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, _, dest M.Socksaddr, done N.CloseHandlerFunc) {
	clearHandshakeDeadline(ctx)
	up, err := s.connect(ctx, N.NetworkUDP, dest)
	if err != nil {
		N.CloseOnHandshakeFailure(c, done, err)
		return
	}
	defer up.Close()
	defer c.Close()
	err = B.CopyPacketConn(ctx, c, B.NewPacketConn(up.(*socks.AssociatePacketConn)))
	if done != nil {
		done(err)
	}
}
func serveListener(settings io.Reader, o options) error {
	local := M.ParseSocksaddr(o.Destination)
	if !local.Addr.IsLoopback() {
		return fmt.Errorf("Snell ingress requires a loopback policy engine")
	}
	mode, err := snellv6.ParseMode(o.Mode)
	if err != nil {
		return err
	}
	service, err := snellv6.NewService(snellv6.ServerOptions{PSK: []byte(o.PSK), Mode: mode, Handler: serverHandler{local}})
	if err != nil {
		return err
	}
	file := os.NewFile(3, "snell-listener")
	l, err := net.FileListener(file)
	file.Close()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer l.Close()
	go func() { io.Copy(io.Discard, settings); cancel(); l.Close() }()
	fmt.Println("OK")
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, 128)
	for {
		c, err := l.Accept()
		if err != nil {
			return nil
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer c.Close()
			abort := context.AfterFunc(ctx, func() { c.Close() })
			defer abort()
			c.SetReadDeadline(time.Now().Add(15 * time.Second))
			service.NewConnection(context.WithValue(ctx, acceptedConnKey{}, c), c, M.SocksaddrFromNet(c.RemoteAddr()), nil)
		}()
	}
}
