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
