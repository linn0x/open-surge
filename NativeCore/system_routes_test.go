//go:build darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/noisysockets/netstack/pkg/tcpip"
	"github.com/noisysockets/netstack/pkg/tcpip/adapters/gonet"
	"github.com/noisysockets/netstack/pkg/tcpip/network/ipv4"
	"github.com/noisysockets/netstack/pkg/tcpip/stack"
	"net.opensurge/core/internal/splitroute"
)

func TestHotCountryUpdateKeepsAuthorizedSystemRoutes(t *testing.T) {
	cfg := routingFixture(t, object{"secret": "fixture"})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	hosts := []string{"203.0.113.23"}
	plan, err := splitroute.Parse(hosts, "en0")
	if err != nil {
		t.Fatal(err)
	}
	session, err := rt.routes.start(plan, "DIRECT", nil, func(net.Conn) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	peer := authSplitPeer(t, session, hosts)
	defer peer.Close()
	path, err := filepath.Abs("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	response := countryRequest(rt.ControllerHandler(), "PUT", "/geoip/country", countryUpdateBody(t, path, 1))
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	status := rt.routes.status()
	if status["state"] != "active" || status["id"] != session["id"] {
		t.Fatalf("authorized session changed: %+v", status)
	}
}

func authSplitPeer(t *testing.T, prepared object, hosts []string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("unix", prepared["socket"].(string), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := hex.DecodeString(prepared["publicKey"].(string))
	if e != nil {
		t.Fatal(e)
	}
	a := splitroute.Approval{Session: prepared["id"].(string), Policy: "DIRECT", Egress: "en0", Hosts: hosts}
	if e = splitroute.VerifyCore(c, a, ed25519.PublicKey(pub)); e != nil {
		t.Fatal(e)
	}
	if _, e = io.WriteString(c, "OSR1 utun77 198.18.1.5\n"); e != nil {
		t.Fatal(e)
	}
	var ack [1]byte
	if _, e = io.ReadFull(c, ack[:]); e != nil || ack[0] != 'A' {
		t.Fatal("activation not acknowledged", ack, e)
	}
	return c
}
func TestSystemRoutesRealStreamsThroughInjectedScopedEgress(t *testing.T) {
	selected := "203.0.113.23"
	p, e := splitroute.Parse([]string{selected}, "en0")
	if e != nil {
		t.Fatal(e)
	}
	tcpEcho, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcpEcho.Close()
	go func() {
		c, e := tcpEcho.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	udpEcho, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer udpEcho.Close()
	go func() {
		b := make([]byte, 4096)
		for {
			n, peer, e := udpEcho.ReadFrom(b)
			if e != nil {
				return
			}
			udpEcho.WriteTo(b[:n], peer)
		}
	}()
	scoped := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != selected+":8777" {
			return nil, errors.New("unexpected destination")
		}
		remote := tcpEcho.Addr().String()
		if network == "udp" {
			remote = udpEcho.LocalAddr().String()
		}
		return new(net.Dialer).DialContext(ctx, network, remote)
	}
	cfg := routingFixture(t, map[string]any{"rules": []string{"MATCH,REJECT"}})
	dial := routeEgress(p, "DIRECT", cfg, scoped)
	var m systemRoutes
	prepared, e := m.start(p, "DIRECT", dial, func(net.Conn) bool { return true })
	if e != nil {
		t.Fatal(e)
	}
	defer m.stop("", true)
	c := authSplitPeer(t, prepared, []string{selected})
	defer c.Close()
	client, link, e := newIPLink()
	if e != nil {
		t.Fatal(e)
	}
	source := tcpip.AddrFrom4([4]byte{198, 18, 1, 5})
	if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: source.WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	reads, writes := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(reads)
		for readIP(c, link, nil) == nil {
		}
	}()
	go func() { defer close(writes); writePackets(ctx, c, link) }()
	defer func() {
		cancel()
		c.Close()
		<-reads
		<-writes
		client.Close()
		client.Wait()
		link.Close()
	}()
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 23}), Port: 8777}
	for _, proto := range []string{"tcp", "udp"} {
		var stream net.Conn
		if proto == "tcp" {
			stream, e = gonet.DialContextTCP(ctx, client, dst, ipv4.ProtocolNumber)
		} else {
			stream, e = gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
		}
		if e != nil {
			t.Fatal(e)
		}
		defer stream.Close()
		stream.SetDeadline(time.Now().Add(2 * time.Second))
		data := []byte("explicit host over " + proto)
		if _, e = stream.Write(data); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, len(data))
		if _, e = io.ReadFull(stream, got); e != nil || !bytes.Equal(data, got) {
			t.Fatal(proto, got, e)
		}
	}
	if _, e = dial(context.Background(), "tcp", "203.0.113.99:8777", ""); e == nil {
		t.Fatal("accepted unselected host")
	}
	connected, e := m.stopInfo(prepared["id"].(string), false)
	if e != nil || !connected {
		t.Fatal(connected, e)
	}
	if _, e = os.Stat(prepared["socket"].(string)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("socket survived stop", e)
	}
}
func TestSystemRouteConcurrentStartStopAndStaleSession(t *testing.T) {
	p, _ := splitroute.Parse([]string{"203.0.113.14"}, "en0")
	var m systemRoutes
	results := make(chan object, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := m.start(p, "DIRECT", nil, func(net.Conn) bool { return false })
			if e == nil {
				results <- v
			}
		}()
	}
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatal("expected single session", len(results))
	}
	first := <-results
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); m.stop(first["id"].(string), false) }()
	}
	wg.Wait()
	second, e := m.start(p, "DIRECT", nil, func(net.Conn) bool { return false })
	if e != nil {
		t.Fatal(e)
	}
	if m.stop(first["id"].(string), false) == nil || m.status()["id"] != second["id"] {
		t.Fatal("previous session stopped new one")
	}
	m.stop("", true)
	if _, e = m.start(p, "DIRECT", nil, func(net.Conn) bool { return false }); !errors.Is(e, net.ErrClosed) {
		t.Fatal(e)
	}
}
func TestFixedProxyRejectsCarrierBackToTunnel(t *testing.T) {
	p, _ := splitroute.Parse([]string{"203.0.113.7"}, "en0")
	cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{{Name: "remote", Type: "socks5", Server: "203.0.113.7", Port: 1080, UDP: true}}})
	dial := routeEgress(p, "remote", cfg, func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected carrier")
		return nil, errors.New("unexpected")
	})
	if _, e := dial(context.Background(), "tcp", netip.MustParseAddrPort("203.0.113.7:80").String(), ""); e == nil {
		t.Fatal("egress loop accepted")
	}
}
