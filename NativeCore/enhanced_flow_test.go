package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const fixtureFlowKey = "92EDC762-2B76-4D8C-B59B-78565F6D92EF"

func TestEnhancedFlowLaunchKey(t *testing.T) {
	r := strings.NewReader(fixtureFlowKey + "next module reply")
	key, err := readEnhancedFlowToken(r)
	rest, _ := io.ReadAll(r)
	if err != nil || string(key) != fixtureFlowKey || string(rest) != "next module reply" {
		t.Fatal("launch key corrupted the existing parent pipe")
	}
	for _, invalid := range []string{"", strings.Repeat("0", 36), "00000000-0000-0000-0000-000000000000"} {
		if _, err := readEnhancedFlowToken(strings.NewReader(invalid)); err == nil {
			t.Fatal("accepted invalid launch key")
		}
	}
}

func enhancedRuntimeFixture(t *testing.T) (*Runtime, net.Addr) {
	t.Helper()
	cfg := routingFixture(t, object{"rules": []string{
		"PROCESS-NAME,/apps/TestClient,DIRECT", "PROCESS-NAME,OtherClient,DIRECT",
		"PROCESS-NAME,com.example.testclient,DIRECT", "MATCH,REJECT",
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
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveRuntimeMixed(ctx, ln, rt) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("enhanced listener did not stop")
		}
	})
	return rt, ln.Addr()
}

func greetEnhancedFlow(t *testing.T, conn net.Conn, path, id string, valid bool) []byte {
	return greetEnhancedMethod(t, conn, path, id, "", valid, enhancedSOCKSMethod)
}

func greetEnhancedMethod(t *testing.T, conn net.Conn, path, id, hostname string, valid bool, method byte) []byte {
	t.Helper()
	greeting := []byte{5, 1, enhancedSOCKSMethod}
	if method == enhancedHostnameMethod {
		greeting = []byte{5, 2, enhancedHostnameMethod, enhancedSOCKSMethod}
	}
	mustWrite(t, conn, greeting)
	if !bytes.Equal(exact(t, conn, 2), []byte{5, method}) {
		t.Fatal("enhanced method not selected")
	}
	client := make([]byte, 32)
	rand.Read(client)
	mustWrite(t, conn, client)
	server := exact(t, conn, 32)
	key := []byte(fixtureFlowKey)
	if !hmac.Equal(exact(t, conn, 32), enhancedMAC(key, "server", client, server, nil)) {
		t.Fatal("bad server proof")
	}
	body := binary.BigEndian.AppendUint16([]byte{1}, uint16(len(path)))
	body = binary.BigEndian.AppendUint16(body, uint16(len(id)))
	body = append(append(body, path...), id...)
	if method == enhancedHostnameMethod {
		body[0] = 2
		body = append(append(body, byte(len(hostname))), hostname...)
	}
	if !valid {
		key = []byte("different-session")
	}
	mustWrite(t, conn, append(body, enhancedMAC(key, "client", client, server, body)...))
	want := byte(0)
	if !valid {
		want = 1
	}
	if !bytes.Equal(exact(t, conn, 2), []byte{1, want}) {
		t.Fatal("unexpected authentication result")
	}
	return enhancedMAC(key, "udp", client, server, nil)[:16]
}

func TestEnhancedTCPProcessAttribution(t *testing.T) {
	rt, address := enhancedRuntimeFixture(t)
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	target := localSOCKSAddress(origin.Addr())
	for _, tc := range []struct {
		path, signingID, rule, display string
		result                         byte
	}{
		{"/apps/TestClient", "com.example.testclient", "/apps/TestClient", "/apps/TestClient", 0},
		{"/other/OtherClient", "", "OtherClient", "/other/OtherClient", 0},
		{"", "com.example.testclient", "com.example.testclient", "com.example.testclient", 0},
		{"", "", "", "", 2},
	} {
		c := connectTestTCP(t, address)
		greetEnhancedFlow(t, c, tc.path, tc.signingID, true)
		mustWrite(t, c, target.appendTo([]byte{5, 1, 0}))
		socksResult(t, c, tc.result)
		if tc.result == 0 {
			peer, err := origin.Accept()
			if err != nil {
				t.Fatal(err)
			}
			mustWrite(t, peer, []byte("ok"))
			if string(exact(t, c, 2)) != "ok" {
				t.Fatal("TCP forwarding failed")
			}
			peer.Close()
		}
		c.Close()
		deadline := time.Now().Add(2 * time.Second)
		for {
			history := rt.recentSnapshot()
			if len(history) > 0 {
				last := history[len(history)-1]
				m := last["metadata"].(object)
				if last["rulePayload"] == tc.rule && m["process"] == tc.display && m["type"] == "Enhanced Mode" {
					if id, _ := m["sourceAppSigningIdentifier"].(string); id != tc.signingID {
						t.Errorf("signing identity = %q, want %q", id, tc.signingID)
					}
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("wrong source identity in routing history: %+v", history)
			}
			time.Sleep(time.Millisecond)
		}
	}
	plain := connectTestTCP(t, address)
	socksGreeting(t, plain)
	mustWrite(t, plain, target.appendTo([]byte{5, 1, 0}))
	socksResult(t, plain, 2)
	rejected := connectTestTCP(t, address)
	greetEnhancedFlow(t, rejected, "/apps/TestClient", "", false)
	if _, err := rejected.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("failed enhanced authentication left command stream open: %v", err)
	}
	disabled := connectTestTCP(t, mixedFixture(t, directTestDial))
	mustWrite(t, disabled, []byte{5, 1, enhancedSOCKSMethod})
	if !bytes.Equal(exact(t, disabled, 2), []byte{5, 255}) {
		t.Fatal("an ordinary listener enabled enhanced attribution")
	}
}

func TestEnhancedUDPProcessAttributionAcrossReload(t *testing.T) {
	rt, address := enhancedRuntimeFixture(t)
	c := connectTestTCP(t, address)
	tag := greetEnhancedFlow(t, c, "/apps/UDPClient", "com.example.testclient", true)
	mustWrite(t, c, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, 3, 0}))
	bound := socksResult(t, c, 0)
	source, err := net.Dial("udp4", bound.String())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	source.SetDeadline(time.Now().Add(3 * time.Second))

	exchange := func(payload string) {
		t.Helper()
		origin, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		// Keep the first port allocated so that the post-reload datagram
		// necessarily opens a new destination flow on the same association.
		t.Cleanup(func() { origin.Close() })
		origin.SetDeadline(time.Now().Add(3 * time.Second))
		header := localSOCKSAddress(origin.LocalAddr()).appendTo([]byte{0, 0, 0})
		wire := append(append(bytes.Clone(tag), header...), payload...)
		// A regular SOCKS datagram must not claim the enhanced relay endpoint.
		plain, err := net.Dial("udp4", bound.String())
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, plain, append(bytes.Clone(header), "ordinary"...))
		plain.Close()
		mustWrite(t, source, wire)
		buf := make([]byte, 128)
		n, from, err := origin.ReadFrom(buf)
		if err != nil || string(buf[:n]) != payload {
			t.Fatalf("origin received %q, %v", buf[:n], err)
		}
		if _, err := origin.WriteTo(buf[:n], from); err != nil {
			t.Fatal(err)
		}
		n, err = source.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], wire) {
			t.Fatalf("enhanced UDP return datagram mismatch: %v", err)
		}
	}
	exchange("before reload")
	updated := routingFixture(t, object{"rules": []string{"PROCESS-NAME,UDPClient,DIRECT", "MATCH,REJECT"}})
	if err := rt.reload(updated); err != nil {
		t.Fatal(err)
	}
	exchange("after reload")
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.ruleHits[0] != 1 || len(rt.active) != 2 {
		t.Fatalf("new UDP flow did not use original identity with new rules: hits %v, flows %d", rt.ruleHits, len(rt.active))
	}
	for _, f := range rt.active {
		if f.metadata.process != "/apps/UDPClient" || f.metadata.signingID != "com.example.testclient" {
			t.Errorf("unexpected UDP metadata %+v", f.metadata)
		}
	}
}
