package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

func cidLongHeader(dcid, scid string) []byte {
	b := append([]byte{0xc0, 0, 0, 0, 1, byte(len(dcid))}, dcid...)
	b = append(b, byte(len(scid)))
	return append(append(b, scid...), 0)
}
func cidShortHeader(id string) []byte {
	return append(append([]byte{0x41}, id...), make([]byte, 20)...)
}

func TestCIDMigrationAndIsolation(t *testing.T) {
	var ids quicTracker
	const scope = "source A"
	client := cidLongHeader("original", "clientid")
	server := cidLongHeader("clientid", "serverid-123")
	if ids.classify(scope, client) != "QUIC" {
		t.Fatal("initial")
	}
	ids.remember(scope, server, true)
	for _, id := range []string{"original", "serverid-123"} {
		if ids.classify(scope, cidShortHeader(id)) != "QUIC" {
			t.Fatal(id)
		}
		if ids.classify("source B", cidShortHeader(id)) != "UDP" {
			t.Fatal("cross-source match")
		}
	}
	for _, id := range []string{"clientid", "serverid-124", "unseenid"} {
		if ids.classify(scope, cidShortHeader(id)) != "UDP" {
			t.Fatal(id)
		}
	}
	for k, v := range ids.entries {
		v.expires = time.Now().Add(-time.Second)
		ids.entries[k] = v
	}
	if ids.classify(scope, cidShortHeader("original")) != "UDP" {
		t.Fatal("expired ID")
	}
	for i := 0; i < maxTrackedCIDs+5; i++ {
		ids.remember(scope, cidLongHeader(string(binary.BigEndian.AppendUint64(nil, uint64(i))), ""), false)
	}
	if len(ids.entries) != maxTrackedCIDs || len(ids.ring) != maxTrackedCIDs {
		t.Fatal("unbounded cache")
	}
}
func TestUDPAssociationMigratedShortHeaderAfterReject(t *testing.T) {
	seen := make(chan string, 3)
	_, send := udpAssociationFixture(t, func(ctx context.Context, _, _, _ string) (net.Conn, error) {
		seen <- routeProtocol(ctx)
		return nil, io.EOF
	})
	send(443, string(cidLongHeader("original", "clientid")))
	if got := awaitUDPEvent(t, seen); got != "QUIC" {
		t.Fatal(got)
	}
	send(8443, string(cidShortHeader("original")))
	if got := awaitUDPEvent(t, seen); got != "QUIC" {
		t.Fatal("migration", got)
	}
	send(8444, string(cidShortHeader("unseenid")))
	if got := awaitUDPEvent(t, seen); got != "UDP" {
		t.Fatal("false positive", got)
	}
}

// Capture a real Initial locally. No external DNS, credentials, or QUIC server.
func captureQUICInitial(t *testing.T) string {
	t.Helper()
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := quic.DialAddr(ctx, receiver.LocalAddr().String(), &tls.Config{ServerName: "example.test", NextProtos: []string{"h3"}}, nil)
		if err == nil {
			conn.CloseWithError(0, "")
		}
	}()
	defer func() { cancel(); <-done }()
	receiver.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 65535)
	n, err := receiver.Read(buf)
	if err != nil || n < 1200 {
		t.Fatalf("QUIC initial: %d bytes, %v", n, err)
	}
	t.Logf("Captured %d-byte QUIC Initial", n)
	return string(buf[:n])
}
