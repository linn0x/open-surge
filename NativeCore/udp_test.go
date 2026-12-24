package main

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Keep the SOCKS negotiation and UDP ingress real, with deterministic control
// over when the destination's datagram Write completes.
type controlledUDPConn struct {
	net.Conn
	writePacket func([]byte) (int, error)
	reading     chan struct{}
	readOnce    sync.Once
	closed      chan struct{}
	closeOnce   sync.Once
}

func (c *controlledUDPConn) Write(p []byte) (int, error) { return c.writePacket(p) }
func (c *controlledUDPConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() { close(c.reading) })
	return c.Conn.Read(p)
}
func (c *controlledUDPConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func udpAssociationFixture(t *testing.T, dial routeDial) (net.Conn, func(uint16, string)) {
	t.Helper()
	control := connectTestTCP(t, mixedFixture(t, dial))
	socksGreeting(t, control)
	mustWrite(t, control, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, 3, 0}))
	bind := socksResult(t, control, 0)
	client, err := net.Dial("udp4", bind.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return control, func(port uint16, data string) {
		t.Helper()
		frame := (socksAddr{"127.0.0.1", port}).appendTo([]byte{0, 0, 0})
		mustWrite(t, client, append(frame, data...))
	}
}

func awaitUDPEvent[T any](t *testing.T, event <-chan T) T {
	t.Helper()
	select {
	case v := <-event:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("UDP relay did not make progress")
	}
	var zero T
	return zero
}

func TestUDPAssociationPreservesOrderAcrossDial(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	firstStarted := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	writes := make(chan string, 2)
	conn := &controlledUDPConn{Conn: local, reading: make(chan struct{}), closed: make(chan struct{})}
	conn.writePacket = func(p []byte) (int, error) {
		if string(p) == "first" {
			close(firstStarted)
			select {
			case <-release:
			case <-conn.closed:
				return 0, net.ErrClosed
			}
		}
		writes <- string(p)
		return len(p), nil
	}
	barrier := make(chan struct{})
	_, send := udpAssociationFixture(t, func(_ context.Context, _, address, _ string) (net.Conn, error) {
		if address == "127.0.0.1:1001" {
			return conn, nil
		}
		close(barrier)
		return nil, io.EOF
	})
	send(1001, "first")
	awaitUDPEvent(t, firstStarted)
	send(1001, "second")
	send(1002, "barrier")
	awaitUDPEvent(t, barrier)
	unblock()
	for _, want := range []string{"first", "second"} {
		if got := awaitUDPEvent(t, writes); got != want {
			t.Fatalf("upstream wrote %q, want %q", got, want)
		}
	}
}

func TestUDPAssociationCloseInterruptsUpstreamWrite(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	warmed, blocked := make(chan struct{}), make(chan struct{})
	conn := &controlledUDPConn{Conn: local, reading: make(chan struct{}), closed: make(chan struct{})}
	conn.writePacket = func(p []byte) (int, error) {
		if string(p) == "warm" {
			close(warmed)
			return len(p), nil
		}
		close(blocked)
		return local.Write(p)
	}
	control, send := udpAssociationFixture(t, func(context.Context, string, string, string) (net.Conn, error) {
		return conn, nil
	})
	send(1001, "warm")
	awaitUDPEvent(t, warmed)
	awaitUDPEvent(t, conn.reading)
	send(1001, "blocked")
	awaitUDPEvent(t, blocked)
	control.Close()
	awaitUDPEvent(t, conn.closed)
}

// A long header recognized by identifyDatagram, not a complete TLS handshake.
const quicTestHeader = "\xc0\x00\x00\x00\x01\x01\x07\x01\x08\x00\x00\x00"

func TestUDPAssociationQUICDuringPendingDial(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	seen := make(chan string, 2)
	_, send := udpAssociationFixture(t, func(ctx context.Context, _, _, _ string) (net.Conn, error) {
		proto := routeProtocol(ctx)
		if proto == "UDP" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
		} else {
			seen <- proto
		}
		return nil, io.EOF
	})
	send(443, "ordinary")
	awaitUDPEvent(t, started)
	send(443, quicTestHeader)
	if got := awaitUDPEvent(t, seen); got != "QUIC" {
		t.Fatal(got)
	}
}

func TestUDPAssociationBlockQUICAfterDirect(t *testing.T) {
	rt, addr := enhancedRuntimeFixture(t)
	if err := rt.reload(routingFixture(t, object{"rules": []string{"PROTOCOL,QUIC,REJECT", "MATCH,DIRECT"}})); err != nil {
		t.Fatal(err)
	}
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ctrl := connectTestTCP(t, addr)
	tag := greetEnhancedFlow(t, ctrl, "/Test", "test.app", true)
	mustWrite(t, ctrl, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, 3, 0}))
	client, err := net.Dial("udp4", socksResult(t, ctrl, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	target := socksAddr{"127.0.0.1", uint16(sink.LocalAddr().(*net.UDPAddr).Port)}
	send := func(data string) {
		header := target.appendTo(append(append([]byte{}, tag...), 0, 0, 0))
		mustWrite(t, client, append(header, data...))
	}
	check := func(want string) {
		t.Helper()
		buf := make([]byte, 128)
		sink.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := sink.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("received %x, want %q, err %v", buf[:n], want, err)
		}
	}
	send("before")
	check("before")
	send(captureQUICInitial(t))
	deadline := time.Now().Add(2 * time.Second)
	for {
		rows := rt.recentSnapshot()
		if len(rows) > 0 && rows[0]["status"] == "Rejected" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("QUIC was not rejected")
		}
		time.Sleep(time.Millisecond)
	}
	send("after")
	check("after")
}

func TestUDPAssociationKeepsQUICShortHeaderOnSelectedRoute(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	writes := make(chan string, 2)
	conn := &controlledUDPConn{Conn: local, reading: make(chan struct{}), closed: make(chan struct{}), writePacket: func(b []byte) (int, error) {
		writes <- string(b)
		return len(b), nil
	}}
	_, send := udpAssociationFixture(t, func(ctx context.Context, _, _, _ string) (net.Conn, error) {
		if routeProtocol(ctx) != "QUIC" {
			return nil, io.EOF
		}
		return conn, nil
	})
	for _, data := range []string{quicTestHeader, "\x40" + string(make([]byte, 20))} {
		send(443, data)
		if got := awaitUDPEvent(t, writes); got != data {
			t.Fatalf("got %x, want %x", got, data)
		}
	}
}
