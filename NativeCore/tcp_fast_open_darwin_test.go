//go:build darwin && cgo

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

func TestFastOpenShadowsocks(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, err := ln.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var enableErr error
	err = raw.Control(func(fd uintptr) { enableErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN, 1) })
	if err != nil || enableErr != nil {
		t.Fatal(err, enableErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	service, err := shadowaead.NewService("aes-128-gcm", nil, "fixture", 60, protocolEcho{})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = service.NewConnection(ctx, c, M.Metadata{}) }()
		}
	}()
	const server = "ss.example.test"
	for _, tt := range []struct {
		name, hosts string
		flag, fast  bool
	}{
		{"disabled", "127.0.0.1", false, false}, {"single", "127.0.0.1", true, true},
		{"warmed-cookie", "127.0.0.1", true, true},
		{"bad-first-address", "::1,127.0.0.1", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := PolicyConfig{Name: "peer", Type: "ss", Server: server, Port: ln.Addr().(*net.TCPAddr).Port, Password: "fixture", Cipher: "aes-128-gcm", TFO: tt.flag}
			cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{p}, "hosts": map[string]string{server: tt.hosts}})
			conn, err := cfg.Dial(ctx, "tcp", "origin.invalid:80", p.Name)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			if _, err := conn.Write([]byte("echo")); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 4)
			if _, err := io.ReadFull(conn, response); err != nil || string(response) != "echo" {
				t.Fatal(string(response), err)
			}
			tc, fast := conn.(*outboundStream).transport.(*fastOpenTCP)
			if fast != tt.fast {
				t.Fatalf("fast-open socket = %t, want %t", fast, tt.fast)
			}
			if fast {
				fd, err := tc.SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				var info *unix.TCPConnectionInfo
				var infoErr error
				if err := fd.Control(func(fd uintptr) {
					info, infoErr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
				}); err != nil || infoErr != nil {
					t.Fatal(err, infoErr)
				}
				// <netinet/tcp.h> puts the Darwin TFO bitfield directly after
				// tcpi_rttvar. x/sys preserves these bits as alignment padding.
				bits := *(*uint32)(unsafe.Add(unsafe.Pointer(&info.Rttvar), unsafe.Sizeof(info.Rttvar)))
				t.Logf("Darwin TCP_CONNECTION_INFO TFO flags = %#x", bits)
			}
		})
	}
}

func TestFastOpenDefersSYNAndReportsRefusal(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	address := ln.Addr().String()
	conn, err := prepareFastOpen(ctx, address, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ln.SetDeadline(time.Now().Add(25 * time.Millisecond))
	if c, err := ln.Accept(); err == nil {
		c.Close()
		t.Fatal("SYN was sent before the first protocol write")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatal(err)
	}
	ln.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("first protocol record")); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected TCP refusal, got %v", err)
	}
}

func TestFastOpenCancelledHandshake(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	p := PolicyConfig{Name: "peer", Type: "http", TFO: true, Server: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{p}})
	go func() {
		c, err := cfg.Dial(ctx, "tcp", "origin.invalid:80", p.Name)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled handshake succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled handshake did not exit")
	}
}

func TestFastOpenSidecarSendsGreetingBeforeReading(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	up, err := prepareFastOpen(ctx, ln.Addr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	sidecar, bridge := net.Pipe()
	defer sidecar.Close()
	defer bridge.Close()
	ended := make(chan struct{})
	go func() { relay(ctx, bridge, bridge, up); close(ended) }()
	ln.SetDeadline(time.Now().Add(30 * time.Millisecond))
	if peer, err := ln.Accept(); err == nil {
		peer.Close()
		t.Fatal("download relay initiated a bare SYN before the helper wrote its handshake")
	}
	ln.SetDeadline(time.Now().Add(time.Second))
	if _, err := sidecar.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(time.Second))
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(peer, greeting); err != nil || string(greeting) != "hi" {
		t.Fatal(string(greeting), err)
	}
	if _, err := peer.Write(greeting); err != nil {
		t.Fatal(err)
	}
	sidecar.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(sidecar, greeting); err != nil || string(greeting) != "hi" {
		t.Fatal(string(greeting), err)
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("sidecar relay did not exit")
	}
}
