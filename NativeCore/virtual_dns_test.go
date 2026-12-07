package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func virtualDNSMessages(host string, typ dnsmessage.Type, records ...dnsmessage.Resource) (dnsmessage.Message, dnsmessage.Message) {
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 345, RecursionDesired: true}, Questions: []dnsmessage.Question{
		{Name: dnsmessage.MustNewName(host + "."), Type: typ, Class: dnsmessage.ClassINET},
	}}
	a := q
	a.Response = true
	a.Answers = records
	return q, a
}

func virtualRR(name string, typ dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET, TTL: 3600}, Body: body}
}

func packedMessage(t *testing.T, m dnsmessage.Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unpackVirtualAnswer(t *testing.T, b []byte, name string) netip.Addr {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil || len(m.Answers) != 1 {
		t.Fatal("unexpected answer", m, err)
	}
	r := m.Answers[0]
	if r.Header.TTL > virtualTTL || r.Header.Name.String() != name+"." {
		t.Fatal(r.Header)
	}
	ip := netip.AddrFrom4(r.Body.(*dnsmessage.AResource).A)
	if !isVirtualIP(ip) {
		t.Fatalf("not virtual: %v", ip)
	}
	return ip
}

func TestVirtualDNSSafeAnswers(t *testing.T) {
	c := routingFixture(t, object{"always-real-ip": []string{"-kept.example", "*.example", "reserved.??.test"}})
	s := newVirtualDNSPool(t.TempDir())
	defer s.close()
	s.acquireLease()
	pub := [4]byte{93, 184, 215, 14}
	rr := virtualRR("edge.cdn.test", dnsmessage.TypeA, &dnsmessage.AResource{A: pub})
	makeAlias := func(host string) netip.Addr {
		cname := virtualRR(host, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: rr.Header.Name})
		q, a := virtualDNSMessages(host, dnsmessage.TypeA, cname, rr)
		return unpackVirtualAnswer(t, s.rewrite(c, packedMessage(t, q), packedMessage(t, a)), host)
	}
	p1, p2 := makeAlias("kept.example"), makeAlias("second.test")
	if p1 == p2 || p1 != makeAlias("kept.example") {
		t.Fatal("cross-site alias or unstable mapping")
	}
	for ip, host := range map[netip.Addr]string{p1: "kept.example", p2: "second.test"} {
		dest, ok := s.restore(ip)
		if !ok || dest.name != host || dest.ip != netip.AddrFrom4(pub) {
			t.Fatal(ip, dest, ok)
		}
	}
	c.virtualDNS = s
	if ips := c.physicalDNSAnswers("kept.example", []netip.Addr{p1, p2}); len(ips) != 1 || ips[0] != netip.AddrFrom4(pub) {
		t.Fatal("unsafe bootstrap addresses", ips)
	}
	for _, tc := range []struct {
		host   string
		addr   [4]byte
		change func(*dnsmessage.Message, *dnsmessage.Message)
	}{
		{"other.example", pub, nil}, {"reserved.ab.test", pub, nil}, {"host.local", pub, nil}, {"lan.test", [4]byte{10, 0, 1, 4}, nil},
		{"negative.test", pub, func(q, a *dnsmessage.Message) { a.RCode = dnsmessage.RCodeNameError }},
		{"truncated.test", pub, func(q, a *dnsmessage.Message) { a.Truncated = true }},
		{"signed.test", pub, func(q, a *dnsmessage.Message) { a.AuthenticData = true }},
		{"cd.test", pub, func(q, a *dnsmessage.Message) { q.CheckingDisabled = true }},
		{"do.test", pub, func(q, a *dnsmessage.Message) {
			q.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Class: 1232, TTL: 0x8000}, Body: &dnsmessage.OPTResource{}}}
		}},
		{"mismatch.test", pub, func(q, a *dnsmessage.Message) { a.ID++ }},
	} {
		q, a := virtualDNSMessages(tc.host, dnsmessage.TypeA, virtualRR(tc.host, dnsmessage.TypeA, &dnsmessage.AResource{A: tc.addr}))
		if tc.change != nil {
			tc.change(&q, &a)
		}
		wire := packedMessage(t, a)
		if !bytes.Equal(wire, s.rewrite(c, packedMessage(t, q), wire)) {
			t.Fatal("rewrote exceptional answer", tc.host)
		}
	}
}

func TestVirtualDNSIPv6AndHTTPS(t *testing.T) {
	cfg := routingFixture(t, nil)
	s := newVirtualDNSPool(t.TempDir())
	defer s.close()
	s.acquireLease()
	ip := netip.MustParseAddr("2606:4700::1111")
	host := "hints.test"
	q, a := virtualDNSMessages(host, dnsmessage.TypeAAAA, virtualRR(host, dnsmessage.TypeAAAA, &dnsmessage.AAAAResource{AAAA: ip.As16()}))
	var dns dnsmessage.Message
	if err := dns.Unpack(s.rewrite(cfg, packedMessage(t, q), packedMessage(t, a))); err != nil {
		t.Fatal(err)
	}
	alias := netip.AddrFrom16(dns.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA)
	if target, ok := s.restore(alias); !ok || target.ip != ip {
		t.Fatal(target, ok)
	}
	// priority 1, target '.', and ascending ipv4hint/ECH/ipv6hint.
	rdata := append([]byte{0, 1, 0, 0, 4, 0, 4, 93, 184, 215, 14, 0, 5, 0, 3, 7, 8, 9, 0, 6, 0, 16}, ip.AsSlice()...)
	q, a = virtualDNSMessages(host, typeHTTPS, virtualRR(host, typeHTTPS, &dnsmessage.UnknownResource{Type: typeHTTPS, Data: rdata}))
	if err := dns.Unpack(s.rewrite(cfg, packedMessage(t, q), packedMessage(t, a))); err != nil {
		t.Fatal(err)
	}
	rewritten := dns.Answers[0].Body.(*dnsmessage.UnknownResource).Data
	hint4, _ := netip.AddrFromSlice(rewritten[7:11])
	hint6, _ := netip.AddrFromSlice(rewritten[len(rewritten)-16:])
	if dst, ok := s.restore(hint4); !ok || dst.ip.String() != "93.184.215.14" || hint6 != alias || !bytes.Equal(rewritten[11:18], rdata[11:18]) {
		t.Fatal("incorrect HTTPS hints or altered ECH", rewritten)
	}
}

func TestVirtualDNSQuarantine(t *testing.T) {
	dir := t.TempDir()
	a := newVirtualDNSPool(dir)
	a.nextBlock = 42
	ip, ok := a.assign(virtualDestination{"first.test", netip.MustParseAddr("1.1.1.1")}, time.Now())
	if !ok {
		t.Fatal("first allocation failed")
	}
	a.close()
	b := newVirtualDNSPool(dir)
	defer b.close()
	b.nextBlock = 42
	if !b.reserved(ip) || b.reserved(netip.MustParseAddr("198.19.200.2")) {
		t.Fatal("incorrect quarantine")
	}
	if _, ok := b.restore(ip); ok {
		t.Fatal("other core's cache survived")
	}
	next, ok := b.assign(virtualDestination{"second.test", netip.MustParseAddr("1.1.1.1")}, time.Now())
	if !ok || ip == next || ip.As4()[2] == next.As4()[2] {
		t.Fatal("reissued cached block after restart")
	}
}

func TestVirtualDNSEnhancedTCPUDP(t *testing.T) {
	rt, address := enhancedRuntimeFixture(t)
	// The real SOCKS upstream sees the real destination on TCP and UDP.
	// Echo inside this loopback test peer; the public address is never contacted.
	peer := mixedFixture(t, func(ctx context.Context, network, dst, src string) (net.Conn, error) {
		if dst != "93.184.215.14:443" {
			return nil, errors.New("wrong proxy destination")
		}
		left, right := net.Pipe()
		go func() { defer right.Close(); io.Copy(right, right) }()
		return left, nil
	}).(*net.TCPAddr)
	cfg := routingFixture(t, object{"proxies": []PolicyConfig{{Name: "peer", Type: "socks5", Server: "127.0.0.1", Port: peer.Port, UDP: true}},
		"rules": []string{"AND,((DOMAIN,chatgpt.com),(IP-CIDR,93.184.215.14/32,no-resolve)),peer", "MATCH,REJECT"}})
	if err := rt.reload(cfg); err != nil {
		t.Fatal(err)
	}

	lease := connectTestTCP(t, address)
	greetEnhancedMethod(t, lease, "", "", "", true, enhancedHostnameMethod)
	mustWrite(t, lease, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, enhancedDNSLease, 0}))
	socksResult(t, lease, 0)
	dns := connectTestTCP(t, address)
	mustWrite(t, dns, []byte{5, 1, enhancedDNSMethod})
	if !bytes.Equal(exact(t, dns, 2), []byte{5, enhancedDNSMethod}) {
		t.Fatal("DNS method")
	}
	nonce := make([]byte, 32)
	mustWrite(t, dns, nonce)
	server := exact(t, dns, 32)
	key := dnsRewriteKey([]byte(fixtureFlowKey))
	if !hmac.Equal(exact(t, dns, 32), enhancedMAC(key, "server", nonce, server, nil)) {
		t.Fatal("DNS server proof")
	}
	body := []byte{1, 0, 0, 0, 0}
	mustWrite(t, dns, append(body, enhancedMAC(key, "client", nonce, server, body)...))
	if !bytes.Equal(exact(t, dns, 2), []byte{1, 0}) {
		t.Fatal("DNS auth")
	}
	rewrite := func(name string) ([]byte, []byte) {
		q, a := virtualDNSMessages(name, dnsmessage.TypeA, virtualRR(name, dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{93, 184, 215, 14}}))
		qb, ab := packedMessage(t, q), packedMessage(t, a)
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(qb)))
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(ab)))
		mustWrite(t, dns, append(append(frame, qb...), ab...))
		return ab, exact(t, dns, int(binary.BigEndian.Uint16(exact(t, dns, 2))))
	}
	_, out := rewrite("chatgpt.com")
	alias := unpackVirtualAnswer(t, out, "chatgpt.com")
	_, other := rewrite("other.test")
	otherIP := unpackVirtualAnswer(t, other, "other.test")
	if otherIP == alias {
		t.Fatal("shared CDN address merged")
	}
	target := socksAddr{alias.String(), 443}
	conn := connectTestTCP(t, address)
	greetEnhancedMethod(t, conn, "/Test", "test.app", "", true, enhancedHostnameMethod)
	mustWrite(t, conn, target.appendTo([]byte{5, 1, 0}))
	socksResult(t, conn, 0)
	mustWrite(t, conn, []byte("tcp"))
	if string(exact(t, conn, 3)) != "tcp" {
		t.Fatal("TCP echo")
	}
	conn.Close()
	otherConn := connectTestTCP(t, address)
	greetEnhancedFlow(t, otherConn, "", "", true)
	mustWrite(t, otherConn, (socksAddr{otherIP.String(), 443}).appendTo([]byte{5, 1, 0}))
	socksResult(t, otherConn, 2)
	ctrl := connectTestTCP(t, address)
	tag := greetEnhancedFlow(t, ctrl, "/Test", "test.app", true)
	mustWrite(t, ctrl, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, 3, 0}))
	bound := socksResult(t, ctrl, 0)
	source, err := net.Dial("udp4", bound.String())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	source.SetDeadline(time.Now().Add(3 * time.Second))
	wire := append(target.appendTo(append(bytes.Clone(tag), 0, 0, 0)), "udp"...)
	mustWrite(t, source, wire)
	if got := exact(t, source, len(wire)); !bytes.Equal(got, wire) {
		t.Fatalf("UDP echo %x != %x", got, wire)
	}
	// Plain inbound cannot route or disclose a synthetic address. An unrelated
	// untouched block retains its original IP rules.
	if p, err := rt.planDial(context.Background(), "tcp", target.String(), ""); err == nil {
		p.done()
		t.Fatal("unauthenticated virtual address")
	}
	ip := netip.AddrFrom4([4]byte{198, 19, alias.As4()[2] + 1, 10})
	if p, err := rt.planDial(context.WithValue(context.Background(), enhancedFlowKey{}, &enhancedFlowIdentity{}), "tcp", net.JoinHostPort(ip.String(), "443"), ""); err != nil {
		t.Fatal(err)
	} else {
		p.done()
		if p.decision.Address != net.JoinHostPort(ip.String(), "443") {
			t.Fatal(p.decision)
		}
	}
	lease.Close()
	deadline := time.Now().Add(time.Second)
	for {
		raw, got := rewrite("after.test")
		if bytes.Equal(raw, got) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("capture lease did not expire")
		}
	}
}

func TestVirtualDNSRequiresSeparateAuthenticationAndCaptureLease(t *testing.T) {
	rt, addr := enhancedRuntimeFixture(t)
	for _, tc := range []struct{ cmd, method byte }{{enhancedDNSLease, 0}, {enhancedDNSLease, enhancedSOCKSMethod}} {
		conn := connectTestTCP(t, addr)
		if tc.method == 0 {
			socksGreeting(t, conn)
		} else {
			greetEnhancedFlow(t, conn, "", "", true)
		}
		mustWrite(t, conn, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, tc.cmd, 0}))
		socksResult(t, conn, 7)
		conn.Close()
	}
	// The DNS capability cannot be used as the transparent-flow key.
	c := connectTestTCP(t, addr)
	mustWrite(t, c, []byte{5, 1, enhancedHostnameMethod})
	if !bytes.Equal(exact(t, c, 2), []byte{5, enhancedHostnameMethod}) {
		t.Fatal("greeting")
	}
	client := make([]byte, 32)
	mustWrite(t, c, client)
	server := exact(t, c, 32)
	exact(t, c, 32)
	body := []byte{2, 0, 0, 0, 0, 0}
	proof := enhancedMAC(dnsRewriteKey([]byte(fixtureFlowKey)), "client", client, server, body)
	mustWrite(t, c, append(body, proof...))
	if !bytes.Equal(exact(t, c, 2), []byte{1, 1}) {
		t.Fatal("DNS key authenticated capture role")
	}
	q, a := virtualDNSMessages("fresh.test", dnsmessage.TypeA, virtualRR("fresh.test", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}))
	raw := packedMessage(t, a)
	if !bytes.Equal(raw, rt.virtualDNS.rewrite(rt.config, packedMessage(t, q), raw)) {
		t.Fatal("rewrite without capture lease")
	}
}

func TestVirtualDNSProxyBootstrapBypass(t *testing.T) {
	cfg := routingFixture(t, object{
		"proxies": []PolicyConfig{{Name: "Proxy", Type: "socks5", Server: "proxy.example", Port: 443}},
		"dns":     object{"nameserver": []string{"127.0.0.1:5353"}, "encrypted-nameserver": []string{"https://secure-dns.example/dns-query"}},
		"hosts":   map[string]string{"private.example": "10.0.1.2", "*.internal.test": "server:https://bootstrap.example/dns-query"},
	})
	for _, host := range []string{"proxy.example", "secure-dns.example", "bootstrap.example", "foo.internal.test", "private.example", "singlelabel", "foo.localhost", "foo.home.arpa"} {
		if !cfg.realDNSName(host) {
			t.Fatalf("bootstrap or local name %s not bypassed", host)
		}
	}
	s := newVirtualDNSPool(t.TempDir())
	defer s.close()
	s.acquireLease()
	now := time.Now().Add(-virtualRetention - time.Second)
	s.mu.Lock()
	name := virtualDestination{"stale.example", netip.MustParseAddr("1.1.1.1")}
	alias, ok := s.assign(name, now)
	s.mu.Unlock()
	if !ok {
		t.Fatal("alias")
	}
	cfg.virtualDNS = s
	if len(cfg.physicalDNSAnswers(name.name, []netip.Addr{alias})) != 0 {
		t.Fatal("expired virtual DNS dial target")
	}
	real := netip.AddrFrom4([4]byte{198, 19, alias.As4()[2] + 1, 5})
	if got := cfg.physicalDNSAnswers("real.lab", []netip.Addr{real}); len(got) != 1 || got[0] != real {
		t.Fatal("untouched private address was filtered")
	}
}
