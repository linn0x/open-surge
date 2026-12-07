package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// Capture the real ClientHello from Go, without resolving or connecting to name.
func fixtureClientHello(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = tls.Client(client, &tls.Config{ServerName: name, MaxVersion: tls.VersionTLS12}).Handshake()
	}()
	header := exact(t, server, 5)
	if header[0] != 22 {
		t.Fatalf("expected a handshake, got %x", header)
	}
	return append(header, exact(t, server, int(binary.BigEndian.Uint16(header[3:])))...)
}

func splitHelloRecords(hello []byte) [][]byte {
	var records [][]byte
	remaining := hello[5:]
	firstSize := 3 // Fragments can even split the handshake header.
	for len(remaining) > 0 {
		n := min(firstSize, len(remaining))
		payload := remaining[:n]
		record := binary.BigEndian.AppendUint16(bytes.Clone(hello[:3]), uint16(len(payload)))
		records = append(records, append(record, payload...))
		remaining = remaining[n:]
		firstSize = 16384
	}
	return records
}

func fixtureHelloExtension(hello []byte, kind uint16, payload []byte) []byte {
	wire := bytes.Clone(hello)
	pos := 5 + 4 + 2 + 32
	pos += 1 + int(wire[pos])
	pos += 2 + int(binary.BigEndian.Uint16(wire[pos:]))
	pos += 1 + int(wire[pos])
	binary.BigEndian.PutUint16(wire[pos:], binary.BigEndian.Uint16(wire[pos:])+uint16(4+len(payload)))
	wire = binary.BigEndian.AppendUint16(wire, kind)
	wire = binary.BigEndian.AppendUint16(wire, uint16(len(payload)))
	wire = append(wire, payload...)
	binary.BigEndian.PutUint16(wire[3:], uint16(len(wire)-5))
	binary.BigEndian.PutUint16(wire[7:], uint16(len(wire)-9))
	return wire
}

func TestEnhancedTCPHostnameAndClientHello(t *testing.T) {
	cfg := routingFixture(t, object{"rules": []string{
		"DOMAIN,one.example,DIRECT", "DOMAIN,two.example,DIRECT,extended-matching", "MATCH,DIRECT",
	}})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	rt.flowToken = []byte(fixtureFlowKey)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the real mux, authentication, relay and routing. Replace only
	// the outbound socket so the fixture never needs DNS or an external peer.
	target := socksAddr{"192.0.2.55", 443}
	plans := make(chan *dialPlan, 1)
	dial := func(ctx context.Context, network, address, source string) (net.Conn, error) {
		p, err := rt.planDial(ctx, network, address, source)
		if err != nil {
			return nil, err
		}
		defer p.done()
		plans <- p
		left, right := net.Pipe()
		go func() {
			defer right.Close()
			if _, err := right.Write([]byte("ready")); err == nil {
				_, _ = io.Copy(right, right)
			}
		}()
		return left, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- serveMixedProxy(ctx, ln, dial, rt) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("enhanced listener did not stop")
		}
	})
	two := fixtureClientHello(t, "two.example")
	// A syntactically valid ECH outer (KDF, AEAD, config ID, encapsulation, payload).
	ech := fixtureHelloExtension(two, 0xfe0d, []byte{0, 0, 1, 0, 1, 42, 0, 1, 7, 0, 1, 8})
	oversized := fixtureHelloExtension(two, 21, make([]byte, enhancedHelloLimit))
	for _, tc := range []struct {
		name, hostname string
		payload        [][]byte
		method         byte
		rule           int
		wantSNI        string
	}{
		{"native-name", "One.Example.", [][]byte{two}, enhancedHostnameMethod, 0, "two.example"},
		{"other-native-name-with-extended-sni", "three.example", [][]byte{two}, enhancedHostnameMethod, 1, "two.example"},
		{"same-ip-other-native-name", "two.example", nil, enhancedHostnameMethod, 1, ""},
		{"fragmented-extended", "", splitHelloRecords(two), enhancedHostnameMethod, 1, "two.example"},
		{"ordinary-rule-ignores-sni", "", [][]byte{fixtureClientHello(t, "one.example")}, enhancedHostnameMethod, 2, "one.example"},
		{"ech", "", [][]byte{ech}, enhancedHostnameMethod, 2, ""},
		{"byte-limit", "", splitHelloRecords(oversized), enhancedHostnameMethod, 2, ""},
		{"partial-timeout", "", [][]byte{two[:15]}, enhancedHostnameMethod, 2, ""},
		{"no-first-packet", "", nil, enhancedHostnameMethod, 2, ""},
		{"plain", "", [][]byte{[]byte("ordinary text")}, enhancedHostnameMethod, 2, ""},
		{"invalid-native-name", "bad/name", [][]byte{two}, enhancedHostnameMethod, 1, "two.example"},
		{"legacy-enhanced", "", [][]byte{two}, enhancedSOCKSMethod, 2, ""},
		{"ordinary-socks", "", [][]byte{two}, 0, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := connectTestTCP(t, ln.Addr())
			defer conn.Close()
			if tc.method == 0 {
				socksGreeting(t, conn)
			} else {
				greetEnhancedMethod(t, conn, "/apps/Fixture", "test.source", tc.hostname, true, tc.method)
			}
			mustWrite(t, conn, target.appendTo([]byte{5, 1, 0}))
			socksResult(t, conn, 0)
			if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			for _, part := range tc.payload {
				mustWrite(t, conn, part)
			}
			if got := string(exact(t, conn, 5)); got != "ready" {
				t.Fatalf("upstream greeting was corrupted: %q", got)
			}
			want := bytes.Join(tc.payload, nil)
			if got := exact(t, conn, len(want)); !bytes.Equal(got, want) {
				t.Fatal("payload changed during inspection")
			}
			mustWrite(t, conn, []byte("after"))
			if got := string(exact(t, conn, 5)); got != "after" {
				t.Fatal("failed to forward bytes arriving after inspection")
			}
			p := <-plans
			if p.decision.Address != target.String() || p.decision.RuleIndex != tc.rule ||
				p.flow.metadata.destinationIP != target.host || p.flow.metadata.sni != tc.wantSNI {
				t.Fatalf("route=%+v metadata=%+v", p.decision, p.flow.metadata)
			}
			if tc.method != 0 && (p.flow.metadata.process != "/apps/Fixture" || p.flow.metadata.signingID != "test.source") {
				t.Fatalf("lost process metadata: %+v", p.flow.metadata)
			}
		})
	}
}
