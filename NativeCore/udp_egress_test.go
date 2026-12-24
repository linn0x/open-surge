package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Exhaust the finite input classes in verification/UDPEgress.smt2 against
// the production planner. Each case is a new authenticated UDP flow.
func TestUDPEgressBoundary(t *testing.T) {
	const domain = "AND,((DOMAIN-SUFFIX,claude.ai),(PROTOCOL,UDP),(DEST-PORT,443)),REJECT"
	const wide = "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT"
	const quic = "PROTOCOL,QUIC,REJECT"
	type sample struct {
		proto  string
		packet []byte
		port   string
	}
	var samples []sample
	for _, port := range []string{"443", "8443"} {
		samples = append(samples, sample{"QUIC", []byte{0xc0, 0, 0, 0, 1, 0, 0, 1}, port}, sample{"UDP", []byte{0x40, 0, 0, 0, 1, 0, 0, 1}, port})
	}
	ctx := context.WithValue(context.Background(), enhancedFlowKey{}, &enhancedFlowIdentity{})
	count := 0
	check := func(rt *Runtime, rule, fallback, host string, known bool) {
		t.Helper()
		for _, packetCase := range samples {
			proto, packet, port := packetCase.proto, packetCase.packet, packetCase.port
			got := identifyDatagram(packet)
			if got != proto {
				t.Fatalf("classification %s != %s", got, proto)
			}
			addr := net.JoinHostPort(host, port)
			p, err := rt.planDial(withRouteProtocol(ctx, got), "udp", addr, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			leaf := p.decision.Leaf
			p.done()
			want := fallback
			if (port == "443" && (rule == wide || (rule == domain && known))) || (rule == quic && proto == "QUIC") {
				want = "REJECT"
			}
			if leaf != want {
				t.Fatalf("%s fallback=%s %s %s got %s want %s", rule, fallback, addr, proto, leaf, want)
			}
			count++
		}
	}
	for _, rule := range []string{domain, wide, quic} {
		for _, fallback := range []string{"DIRECT", "REJECT", "peer"} {
			cfg := routingFixture(t, object{
				"proxies": []PolicyConfig{{Name: "peer", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: true}},
				"rules":   []string{rule, "MATCH," + fallback},
			})
			rt, err := newRuntime(cfg, "")
			if err != nil {
				t.Fatal(err)
			}
			rt.virtualDNS.acquireLease()
			for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
				alias, ok := rt.virtualDNS.assign(virtualDestination{"api.claude.ai", netip.MustParseAddr(ip)}, time.Now())
				if !ok {
					t.Fatal("alias")
				}

				check(rt, rule, fallback, ip, false)
				check(rt, rule, fallback, alias.String(), true)
			}
			check(rt, rule, fallback, "claude.ai", true)
			check(rt, rule, fallback, "api.claude.ai", true)
			check(rt, rule, fallback, "notclaude.ai", false)
			rt.Close()
		}
	}
	t.Logf("checked %d UDP routing cases", count)
}

func TestUDPProtectionModes(t *testing.T) {
	for _, policy := range []string{"rules", "strict", "guarded"} {
		c := routingFixture(t, object{
			"proxies":      []PolicyConfig{{Name: "peer", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: true}},
			"proxy-groups": []GroupConfig{{Name: "group", Type: "select", Proxies: []string{"DIRECT", "peer"}}},
			"rules":        []string{"DOMAIN,allowed.test,DIRECT", "DOMAIN,proxy.test,peer", "DOMAIN,group.test,group", "MATCH,DIRECT"}})
		c.udpProtection.Store(&policy)
		for _, mode := range []string{"rule", "direct", "global"} {
			for _, host := range []string{"allowed.test", "proxy.test", "group.test", "192.0.2.1", "2001:db8::1"} {
				for _, port := range []int{443, 8443} {
					for _, proto := range []string{"QUIC", "UDP", "TCP"} {
						network := "udp"
						if proto == "TCP" {
							network = "tcp"
						}
						d, err := c.Decide(context.Background(), RouteInput{Host: host, Port: port, Network: network, Protocol: proto}, mode, map[string]string{"group": "DIRECT", "GLOBAL": "DIRECT"})
						if err != nil {
							t.Fatal(err)
						}
						want := "DIRECT"
						if mode == "rule" && host == "proxy.test" {
							want = "peer"
						}
						if network == "udp" {
							if policy == "strict" && port == 443 {
								want = "REJECT"
							}
							if policy == "guarded" && want == "DIRECT" && !(mode == "rule" && host == "allowed.test") {
								want = "REJECT"
							}
						}
						if d.Leaf != want {
							t.Fatalf("%s %s %s:%d %s got %s want %s", policy, mode, host, port, proto, d.Leaf, want)
						}
					}
				}
			}
		}
	}
}

func TestUDPProtectionReloadAndProxyFailure(t *testing.T) {
	c := routingFixture(t, nil)
	guarded := "guarded"
	c.udpProtection.Store(&guarded)
	rt, err := newRuntime(c, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	next := routingFixture(t, object{"proxies": []PolicyConfig{{Name: "noUDP", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: false}}, "rules": []string{"DEST-PORT,443,noUDP", "MATCH,DIRECT"}})
	if err := rt.reload(next); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.0.0.1:443", "127.0.0.1:8443"} {
		conn, err := rt.Dial(context.Background(), "udp", address, "127.0.0.1:1234")
		if err == nil {
			conn.Close()
			t.Fatal("unexpected fallback", address)
		}
	}
}
