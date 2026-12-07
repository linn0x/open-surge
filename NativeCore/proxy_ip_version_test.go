package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestProxyIPVersionCONNECT(t *testing.T) {
	const server = "local-proxy.invalid"
	const target = "only-the-remote-can-resolve.invalid:443"
	type observed struct{ sni, host string }
	seen := make(chan observed, 8)
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- observed{r.TLS.ServerName, r.Host}
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	endpoint := proxy.Listener.Addr().(*net.TCPAddr)
	for _, tt := range []struct {
		version, host, mapping, sni string
		ok                          bool
	}{
		{"dual", server, "::1,127.0.0.1", server, true},
		{"v4-only", server, "::1,127.0.0.1", server, true},
		{"v4-only", server, "::1", server, false},
		{"v6-only", server, "127.0.0.1", server, false},
		{"v6-only", "127.0.0.1", "::1", "", true},
		{"prefer-v6", server, "::1,127.0.0.1", server, true},
	} {
		t.Run(tt.version+"-"+tt.host+"-"+tt.mapping, func(t *testing.T) {
			node := PolicyConfig{Name: "peer", Type: "http", Server: tt.host, Port: endpoint.Port, TLS: true, SkipCertVerify: true, IPVersion: tt.version}
			cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{node}, "hosts": map[string]string{server: tt.mapping}})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := cfg.Dial(ctx, "tcp", target, node.Name)
			if err != nil {
				if tt.ok || !strings.Contains(err.Error(), "no usable address") {
					t.Fatal(err)
				}
				return
			}
			defer conn.Close()
			if !tt.ok {
				t.Fatal("a connection used the excluded family")
			}
			if got := <-seen; got != (observed{tt.sni, target}) {
				t.Fatalf("unexpected TLS name or CONNECT target: %+v", got)
			}
		})
	}
	if err := validateOutbound(PolicyConfig{Type: "http", IPVersion: "ipv10"}); err == nil {
		t.Fatal("invalid ip-version accepted")
	}
}

func TestProxyIPVersionUnderlyingResolvesRemotely(t *testing.T) {
	const outer = "remote-proxy.invalid"
	seen := make(chan string, 1)
	entry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Host
		w.WriteHeader(http.StatusForbidden)
	}))
	defer entry.Close()
	addr := entry.Listener.Addr().(*net.TCPAddr)
	nodes := []PolicyConfig{
		{Name: "outer", Type: "http", Server: outer, Port: 8080, IPVersion: "v6-only", DialerProxy: "entry"},
		{Name: "entry", Type: "http", Server: addr.IP.String(), Port: addr.Port},
	}
	cfg := routingFixture(t, map[string]any{"proxies": nodes, "hosts": map[string]string{outer: "127.0.0.1"}})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := cfg.Dial(ctx, "tcp", "destination.invalid:443", "outer"); err == nil {
		c.Close()
		t.Fatal("expected the entry proxy to refuse CONNECT")
	}
	select {
	case addr := <-seen:
		if addr != outer+":8080" {
			t.Fatalf("underlying proxy received %q", addr)
		}
	default:
		t.Fatal("underlying proxy never received the domain")
	}
}

func TestProxyIPVersionPreferredFamily(t *testing.T) {
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()
	for _, tt := range []struct {
		version string
		want    netip.Addr
	}{
		{"v4-only", v4}, {"v6-only", v6}, {"prefer-v4", v4}, {"prefer-v6", v6},
	} {
		other := v4
		if tt.want == v4 {
			other = v6
		}
		for _, network := range []string{"tcp", "udp"} {
			t.Run(tt.version+"-"+network, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				left, right := net.Pipe()
				defer left.Close()
				defer right.Close()
				attempted := make(chan string, 2)
				dial := func(_ context.Context, n, addr string) (net.Conn, error) {
					attempted <- addr
					if n != network || addr != net.JoinHostPort(tt.want.String(), "53") {
						return nil, errors.New("wrong address or network")
					}
					return left, nil
				}
				_, err := dialResolvedAddresses(ctx, network, "53", tt.version, []netip.Addr{other, tt.want}, dial)
				if err != nil {
					t.Fatal(err)
				}
				if got := <-attempted; got != net.JoinHostPort(tt.want.String(), "53") {
					t.Fatalf("first dial attempted %s", got)
				}
			})
		}
	}
	// A stalled IPv6 connection should remain live while IPv4 starts after
	// the documented head start. Winning the race cancels the pending dial.
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	aborted := make(chan struct{})
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	start := time.Now()
	dial := func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == v6.String() {
			<-ctx.Done()
			close(aborted)
			return nil, ctx.Err()
		}
		if time.Since(start) < 3*time.Second {
			return nil, errors.New("secondary family started too early")
		}
		return left, nil
	}
	_, err := dialResolvedAddresses(ctx, "tcp", "443", "prefer-v6", []netip.Addr{v4, v6}, dial)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-aborted:
	case <-ctx.Done():
		t.Fatal("pending connection survived fallback")
	}
}

func TestProxyIPVersionLimitsDNSQueries(t *testing.T) {
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	var a, aaaa atomic.Int32
	go func() {
		var wire [1500]byte
		for {
			n, peer, err := dns.ReadFrom(wire[:])
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if err := msg.Unpack(wire[:n]); err != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 60}
			msg.Header.Response = true
			msg.Header.RecursionAvailable = true
			switch q.Type {
			case dnsmessage.TypeA:
				a.Add(1)
				msg.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
			case dnsmessage.TypeAAAA:
				aaaa.Add(1)
				msg.Answers = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.AAAAResource{AAAA: netip.IPv6Loopback().As16()}}}
			}
			if answer, err := msg.Pack(); err == nil {
				_, _ = dns.WriteTo(answer, peer)
			}
		}
	}()
	cfg := routingFixture(t, map[string]any{"dns": map[string]any{"enable": true, "nameserver": []string{dns.LocalAddr().String()}}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, tt := range []struct {
		version   string
		host      string
		wantA, v6 int32
	}{
		{"v4-only", "127.0.0.1", 1, 0}, {"v6-only", "::1", 1, 1}, {"v4-only", "127.0.0.1", 1, 1},
	} {
		conn, err := cfg.dialIPVersion(ctx, "udp", "family.test:1234", tt.version)
		if err != nil {
			t.Fatal(err)
		}
		remote := conn.RemoteAddr().(*net.UDPAddr).IP.String()
		conn.Close()
		if remote != tt.host || a.Load() != tt.wantA || aaaa.Load() != tt.v6 {
			t.Fatalf("%s selected %s, DNS queries A=%d AAAA=%d", tt.version, remote, a.Load(), aaaa.Load())
		}
	}
}
