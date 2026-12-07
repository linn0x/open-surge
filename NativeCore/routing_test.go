package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/dns/dnsmessage"
)

func routingFixture(t *testing.T, settings map[string]any) *CoreConfig {
	t.Helper()
	if settings == nil {
		settings = map[string]any{}
	}
	settings["mixed-port"] = 16152
	if _, ok := settings["rules"]; !ok {
		settings["rules"] = []string{"MATCH,DIRECT"}
	}
	b, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func TestRouteOrderDNSFlagsAndBoundary(t *testing.T) {
	c := routingFixture(t, map[string]any{
		"hosts": map[string]string{"only.test": "192.0.2.99", "*.dev.test": "192.0.2.33", "special.dev.test": "192.0.2.44"},
		"rules": []string{"DOMAIN-SUFFIX,keep.test,DIRECT", "IP-CIDR,192.0.2.0/24,REJECT,no-resolve", "SRC-IP-CIDR,10.0.0.1/32,DIRECT", "DST-PORT,1000-1100,REJECT", "IP-CIDR,192.0.2.0/24,DIRECT", "MATCH,REJECT"},
	})
	for _, scenario := range []struct {
		host, src   string
		port, index int
		address     string
	}{
		{"x.keep.test", "", 80, 0, "x.keep.test:80"}, {"192.0.2.3", "", 80, 1, "192.0.2.3:80"},
		{"only.test", "10.0.0.1", 80, 2, "only.test:80"}, {"notkeep.test", "", 1010, 3, "notkeep.test:1010"},
		{"special.dev.test", "", 80, 4, "192.0.2.44:80"}, {"one.dev.test", "", 80, 4, "192.0.2.33:80"},
	} {
		d, err := c.Decide(context.Background(), RouteInput{Host: scenario.host, SourceIP: scenario.src, Port: scenario.port}, "rule", nil)
		if err != nil || d.Address != scenario.address || d.RuleIndex != scenario.index {
			t.Fatalf("%+v: decided %+v / %v", scenario, d, err)
		}
	}
}
func TestNestedSelectionsAndReject(t *testing.T) {
	c := routingFixture(t, map[string]any{"proxy-groups": []GroupConfig{
		{Name: "a", Type: "select", Proxies: []string{"b", "DIRECT"}}, {Name: "b", Type: "select", Proxies: []string{"DIRECT", "REJECT"}}}, "rules": []string{"MATCH,a"}})
	ctx := context.Background()
	in := RouteInput{Host: "unresolved.invalid", Port: 80}
	d, err := c.Decide(ctx, in, "rule", map[string]string{"b": "REJECT"})
	if err != nil || !slices.Equal(d.Chain, []string{"a", "b", "REJECT"}) {
		t.Fatalf("%+v, %v", d, err)
	}
	if _, err = c.Dial(ctx, "tcp", d.Address, d.Leaf); !errors.Is(err, ErrRejected) {
		t.Fatalf("REJECT leaked: %v", err)
	}
	d, err = c.Decide(ctx, in, "direct", nil)
	if err != nil || d.Leaf != "DIRECT" {
		t.Fatal(d, err)
	}
	d, err = c.Decide(ctx, in, "global", map[string]string{"GLOBAL": "REJECT"})
	if err != nil || d.Leaf != "REJECT" {
		t.Fatal(d, err)
	}
	_, err = parseConfig([]byte(`{"mixed-port":9999,"rules":["MATCH,a"],"proxy-groups":[{"name":"a","type":"select","proxies":["a"]}]}`))
	if err == nil {
		t.Fatal("cycle accepted")
	}
}
func TestFailoverHealthUsesActualRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	c := routingFixture(t, map[string]any{"proxy-groups": []GroupConfig{
		{Name: "manual", Type: "select", Proxies: []string{"DIRECT", "REJECT"}},
		{Name: "f", Type: "fallback", Proxies: []string{"manual", "DIRECT"}, URL: srv.URL, Interval: 3600},
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c.RunHealthChecks(ctx, func() map[string]string { return map[string]string{"manual": "REJECT"} })
	for c.CurrentGroup("f", nil) != "DIRECT" {
		select {
		case <-ctx.Done():
			t.Fatal("health check did not select DIRECT")
		case <-time.After(5 * time.Millisecond):
		}
	}
}
func TestCustomDNSNoPublicResolver(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) == 0 {
				continue
			}
			q.Header.Response = true
			q.Header.RecursionAvailable = true
			question := q.Questions[0]
			if question.Type == dnsmessage.TypeA {
				q.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 201}}}}
			}
			b, err := q.Pack()
			if err == nil {
				_, _ = server.WriteTo(b, addr)
			}
		}
	}()
	c := routingFixture(t, map[string]any{"dns": map[string]any{"enable": true, "nameserver": []string{server.LocalAddr().String()}}, "ipv6": false})
	ips, err := c.lookup(context.Background(), "only-via-local.invalid.")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.201" {
		t.Fatal(ips, err)
	}
}

type protocolEcho struct{}

func (protocolEcho) NewConnection(_ context.Context, conn net.Conn, _ M.Metadata) error {
	defer conn.Close()
	_, err := io.Copy(conn, conn)
	return err
}
func (protocolEcho) NewPacketConnection(_ context.Context, _ N.PacketConn, _ M.Metadata) error {
	return errors.New("unused")
}
func (protocolEcho) NewError(context.Context, error) {}
func (h protocolEcho) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, dst M.Socksaddr, closed N.CloseHandlerFunc) {
	err := h.NewConnection(ctx, conn, M.Metadata{Destination: dst})
	if closed != nil {
		closed(err)
	}
}
func (protocolEcho) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	conn.Close()
}

func TestEncryptedOutboundsInterop(t *testing.T) {
	const user = "3982a689-108a-439f-829d-bfeae56584ba"
	for _, kind := range []string{"vmess", "vless", "ss"} {
		t.Run(kind, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			h := protocolEcho{}
			var serve func(net.Conn) error
			p := PolicyConfig{Name: "node", Type: kind, UUID: user, Server: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
			switch kind {
			case "vmess":
				p.Cipher = "auto"
				service := vmess.NewService[int](h)
				if err = service.UpdateUsers([]int{1}, []string{user}, []int{0}); err != nil {
					t.Fatal(err)
				}
				if err = service.Start(); err != nil {
					t.Fatal(err)
				}
				defer service.Close()
				serve = func(conn net.Conn) error { return service.NewConnection(ctx, conn, M.Socksaddr{}, nil) }
			case "vless":
				service := vless.NewService[int](logger.NOP(), h)
				service.UpdateUsers([]int{1}, []string{user}, []string{""})
				serve = func(conn net.Conn) error { return service.NewConnection(ctx, conn, M.Socksaddr{}, nil) }
			case "ss":
				p.Password = "fixture"
				p.Cipher = "aes-128-gcm"
				service, err := shadowaead.NewService(p.Cipher, nil, p.Password, 60, h)
				if err != nil {
					t.Fatal(err)
				}
				serve = func(conn net.Conn) error { return service.NewConnection(ctx, conn, M.Metadata{}) }
			}
			go func() {
				conn, e := ln.Accept()
				if e == nil {
					defer conn.Close()
					_ = serve(conn)
				}
			}()
			c := routingFixture(t, map[string]any{"proxies": []PolicyConfig{p}})
			conn, err := c.Dial(ctx, "tcp", "origin.invalid:80", "node")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = conn.Write([]byte("round trip")); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, len("round trip"))
			if _, err = io.ReadFull(conn, b); err != nil || string(b) != "round trip" {
				t.Fatalf("read %q: %v", b, err)
			}
		})
	}
}
func TestHTTPProxyAuthAndBufferedTunnel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "origin.invalid:80" || r.Header.Get("Proxy-Authorization") != "Basic YTpi" {
			http.Error(w, "denied", 403)
			return
		}
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		buf.WriteString("HTTP/1.1 200 Connected\r\n\r\nserver greeting\n")
		buf.Flush()
		io.Copy(c, c)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	n, _ := strconv.Atoi(port)
	c := routingFixture(t, map[string]any{"proxies": []PolicyConfig{{Name: "h", Type: "http", Server: host, Port: n, Username: "a", Password: "b"}}})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := c.Dial(ctx, "tcp", "origin.invalid:80", "h")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	buf := make([]byte, len("server greeting\n"))
	_, err = io.ReadFull(conn, buf)
	if err != nil || string(buf) != "server greeting\n" {
		t.Fatal(err, string(buf))
	}
}

func TestCompoundRulesAndInputMetadata(t *testing.T) {
	c := routingFixture(t, map[string]any{
		"hosts": map[string]string{"app.edge.test": "192.0.2.7"},
		"rules": []string{
			"AND,((DOMAIN-WILDCARD,*.edge.?est),(IN-PORT,>=16152),(NOT,((SRC-IP,127.0.0.1))),(OR,((PROTOCOL,QUIC),(PROTOCOL,STUN))),(IP-CIDR,192.0.2.0/24)),REJECT",
			"AND,((HOSTNAME-TYPE,DOMAIN),(PROTOCOL,TCP),(DEST-PORT,<444)),DIRECT",
			"AND,((HOSTNAME-TYPE,SIMPLE),(SRC-PORT,>4000)),REJECT",
			"HOSTNAME-TYPE,IPv6,DIRECT",
			"HOSTNAME-TYPE,IPv4,DIRECT",
			"MATCH,REJECT",
		},
	})
	for _, tc := range []struct {
		in      RouteInput
		index   int
		address string
	}{
		{RouteInput{Host: "app.edge.test", Port: 443, Protocol: "QUIC"}, 0, "192.0.2.7:443"},
		{RouteInput{Host: "app.edge.test", Port: 443, Protocol: "STUN"}, 0, "192.0.2.7:443"},
		{RouteInput{Host: "app.edge.test", Port: 443, SourceIP: "127.0.0.1", Protocol: "QUIC"}, 5, "app.edge.test:443"},
		{RouteInput{Host: "app.edge.test", Port: 443, InPort: 16000, Protocol: "QUIC"}, 5, "app.edge.test:443"},
		{RouteInput{Host: "api.example", Port: 443, Protocol: "HTTPS"}, 1, "api.example:443"},
		{RouteInput{Host: "api.example", Port: 444, Network: "tcp"}, 5, "api.example:444"},
		{RouteInput{Host: "printer", Port: 80, SourcePort: 4001}, 2, "printer:80"},
		{RouteInput{Host: "::1", Port: 80}, 3, "[::1]:80"},
		{RouteInput{Host: "127.0.0.1", Port: 80}, 4, "127.0.0.1:80"},
	} {
		d, err := c.Decide(context.Background(), tc.in, "rule", nil)
		if err != nil || d.RuleIndex != tc.index || d.Address != tc.address {
			t.Errorf("input %+v: got %+v, %v", tc.in, d, err)
		}
	}
}

func TestRejectsMalformedCompoundRules(t *testing.T) {
	for _, line := range []string{
		"AND,(),DIRECT", "OR,((DOMAIN,x),()),DIRECT", "NOT,((DOMAIN,x),(DOMAIN,y)),DIRECT",
		"AND,((DOMAIN,x)),DIRECT,garbage", "OR,((DOMAIN,x),DIRECT", "NOT,((UNKNOWN,x)),DIRECT",
		"IN-PORT,>65536,DIRECT", "PROTOCOL,FUTURE,DIRECT", "HOSTNAME-TYPE,email,DIRECT",
	} {
		if _, err := compileRule(line); err == nil {
			t.Errorf("accepted malformed %s", line)
		}
	}
	predicate := "DOMAIN,x"
	for range 11 {
		predicate = "NOT,((" + predicate + "))"
	}
	if _, err := compileRule(predicate + ",DIRECT"); err == nil {
		t.Error("accepted excessive rule depth")
	}
}

func TestDatagramProtocolClassification(t *testing.T) {
	stun := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	quic := []byte{0xc0, 0, 0, 0, 1, 1, 7, 1, 8, 0, 0, 0}
	for _, tc := range []struct {
		payload []byte
		want    string
	}{{stun, "STUN"}, {quic, "QUIC"}, {quic[:6], "UDP"}, {stun[:19], "UDP"}, {append(stun, 0), "UDP"}, {[]byte("normal datagram"), "UDP"}} {
		if got := identifyDatagram(tc.payload); got != tc.want {
			t.Errorf("%x: got %s, want %s", tc.payload, got, tc.want)
		}
	}
}
