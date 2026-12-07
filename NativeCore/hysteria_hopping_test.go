package main

import (
	"context"
	"crypto/tls"
	"io"
	"math"
	"net"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/logger"
)

func TestHysteriaPortHoppingConfig(t *testing.T) {
	ports, interval, err := hysteriaHoppingOptions(PolicyConfig{PortHopping: " 6-7;2;1-4;4-5;65535 "})
	if err != nil || !slices.Equal(ports, []string{"1:7", "65535:65535"}) || interval != 0 {
		t.Fatalf("default interval and deduplicated ports: %v %v %v", ports, interval, err)
	}
	ports, interval, err = hysteriaHoppingOptions(PolicyConfig{PortHoppingInterval: 30, DialerProxy: "Upstream"})
	if err != nil || len(ports) != 0 || interval != 30*time.Second {
		t.Fatalf("interval without hopping: %v %v %v", ports, interval, err)
	}
	for _, p := range []PolicyConfig{
		{PortHopping: "123;0"}, {PortHopping: "65534-65536"}, {PortHopping: "5000-4000"},
		{PortHopping: "123;"}, {PortHopping: "-123"}, {PortHopping: "1::2"}, {PortHopping: "abc"},
		{PortHopping: "1-65535", DialerProxy: "Upstream"}, {PortHoppingInterval: -1},
		{PortHoppingInterval: math.MaxInt64/int(time.Second) + 1},
	} {
		p.Type = "hysteria2"
		p.Password = "test"
		if err := validateOutbound(p); err == nil {
			t.Errorf("accepted invalid hopping options: ports=%q interval=%d dialer=%q", p.PortHopping, p.PortHoppingInterval, p.DialerProxy)
		}
	}
}

func TestHysteriaHoppingPreservesTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	signer := httptest.NewTLSServer(nil)
	cert := signer.TLS.Certificates
	signer.Close()
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendAddr := backend.LocalAddr().(*net.UDPAddr).AddrPort()
	server, err := hysteria2.NewService[string](hysteria2.ServiceOptions{
		Context: ctx, Logger: logger.NOP(), TLSConfig: testTLS{wireTLS{&tls.Config{Certificates: cert, NextProtos: []string{"h3"}}}},
		Handler: advancedEcho{}, UDPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	server.UpdateUsers([]string{"fixture"}, []string{"fixture"})
	if err = server.Start(backend); err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	// The server's second public port forwards to the same QUIC listener.
	alias, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer alias.Close()
	aliasAddr := alias.LocalAddr().(*net.UDPAddr).AddrPort()
	go func() {
		var client netip.AddrPort
		buf := make([]byte, 65535)
		for {
			n, src, err := alias.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			dest := backendAddr
			if src == backendAddr {
				dest = client
			} else {
				client = src
			}
			if dest.IsValid() {
				_, _ = alias.WriteToUDPAddrPort(buf[:n], dest)
			}
		}
	}()

	// Port 1 is the declared primary and must never be dialed.
	p := PolicyConfig{Type: "hysteria2", Name: "hopping", Server: "127.0.0.1", Port: 1, Password: "fixture",
		PortHopping:         strconv.Itoa(int(backendAddr.Port())) + ";" + strconv.Itoa(int(aliasAddr.Port())),
		PortHoppingInterval: 1, SkipCertVerify: true, UDP: true}
	pool := &advancedPool{}
	defer pool.retire()
	shared := context.WithValue(ctx, advancedPoolKey{}, pool)
	opened := make(chan string, 8)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		select {
		case opened <- addr:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	waitCarrier := func() {
		t.Helper()
		select {
		case addr := <-opened:
			if addr != backendAddr.String() && addr != aliasAddr.String() {
				t.Fatalf("unexpected physical peer: %s", addr)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("no carrier on a hopping port within four seconds")
		}
	}
	var streams []net.Conn
	for _, network := range []string{"tcp", "udp"} {
		c, err := advancedDial(shared, network, "127.0.0.1:19573", p, dial)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		streams = append(streams, c)
	}
	echo := func(payload string) {
		t.Helper()
		for _, stream := range streams {
			stream.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(stream, payload); err != nil {
				t.Fatal(err)
			}
			resp := make([]byte, len(payload))
			if _, err = io.ReadFull(stream, resp); err != nil || string(resp) != payload {
				t.Fatalf("echo %q: %v", resp, err)
			}
		}
	}
	waitCarrier()
	echo("before renewal")
	waitCarrier()
	echo("after renewal")
}
