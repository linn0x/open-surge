package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

func responseForDNS(wire []byte, ip [4]byte) ([]byte, string, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil {
		return nil, "", err
	}
	if len(msg.Questions) != 1 {
		return nil, "", fmt.Errorf("missing question")
	}
	q := msg.Questions[0]
	msg.Header.Response = true
	msg.Header.RecursionAvailable = true
	if q.Type == dnsmessage.TypeA {
		msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}, Body: &dnsmessage.AResource{A: ip}}}
	}
	response, err := msg.Pack()
	return response, q.Name.String(), err
}

func TestEncryptedDNSAndPlaintextBootstrapSeparation(t *testing.T) {
	certFixture := httptest.NewTLSServer(nil)
	security := certFixture.TLS.Clone()
	certFixture.Close()
	bootstrap, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Close()
	var leaked, bootCount atomic.Int32
	go func() {
		buf := make([]byte, 2000)
		for {
			n, peer, err := bootstrap.ReadFrom(buf)
			if err != nil {
				return
			}
			out, name, err := responseForDNS(buf[:n], [4]byte{127, 0, 0, 1})
			if err != nil {
				continue
			}
			if name != "resolver.test." {
				leaked.Add(1)
			} else {
				bootCount.Add(1)
			}
			_, _ = bootstrap.WriteTo(out, peer)
		}
	}()
	for _, kind := range []string{"tcp", "tls", "https", "h3", "quic"} {
		t.Run(kind, func(t *testing.T) {
			address := testDNSUpstream(t, kind, security)
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			up := kind + "://resolver.test:" + port
			if kind == "https" || kind == "h3" {
				up += "/dns-query"
			}
			c := routingFixture(t, map[string]any{
				"ipv6": false,
				"dns":  map[string]any{"enable": true, "nameserver": []string{bootstrap.LocalAddr().String()}, "encrypted-nameserver": []string{up}, "skip-cert-verify": true},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			ips, err := c.lookup(ctx, "destination.test")
			if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.7" {
				t.Fatalf("%v %v", ips, err)
			}
		})
	}
	if bootCount.Load() == 0 || leaked.Load() != 0 {
		t.Fatalf("%d bootstrap, %d leaked", bootCount.Load(), leaked.Load())
	}
}

func TestHostEncryptedDNSBootstrapsWithinItsOwnSuffix(t *testing.T) {
	for _, mode := range []string{"default-bootstrap", "static-host", "per-host-bootstrap", "sibling-bootstrap"} {
		t.Run(mode, func(t *testing.T) {
			const resolverHost, dest = "dns.corp.test", "service.corp.test"
			plain, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer plain.Close()
			var bootCount, destCount, unexpected atomic.Int32
			go func() {
				b := make([]byte, 2048)
				for {
					n, peer, err := plain.ReadFrom(b)
					if err != nil {
						return
					}
					answer, name, err := responseForDNS(b[:n], [4]byte{127, 0, 0, 1})
					if err == nil {
						switch {
						case name == resolverHost+".":
							bootCount.Add(1)
						case mode == "sibling-bootstrap" && name == dest+".":
							// The mixed resolver group also races this peer for the data query.
							var msg dnsmessage.Message
							_ = msg.Unpack(answer)
							msg.Answers = nil
							msg.RCode = dnsmessage.RCodeNameError
							answer, _ = msg.Pack()
						default:
							unexpected.Add(1)
						}
						_, _ = plain.WriteTo(answer, peer)
					}
				}
			}()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query, _ := io.ReadAll(r.Body)
				answer, name, err := responseForDNS(query, [4]byte{198, 51, 100, 39})
				if err != nil || name != dest+"." {
					t.Errorf("unexpected encrypted query %q, %v", name, err)
				}
				destCount.Add(1)
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(answer)
			}))
			defer server.Close()
			_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
			hosts := map[string]string{"*.corp.test": "server:https://" + net.JoinHostPort(resolverHost, port) + "/dns-query"}
			nameserver := plain.LocalAddr().String()
			switch mode {
			case "static-host":
				hosts[resolverHost] = "127.0.0.1"
			case "per-host-bootstrap":
				hosts[resolverHost] = "server:" + nameserver
				nameserver = "127.0.0.1:1"
			case "sibling-bootstrap":
				hosts["*.corp.test"] += ", server:" + nameserver
				nameserver = "127.0.0.1:1"
			}
			cfg := routingFixture(t, map[string]any{"ipv6": false, "hosts": hosts,
				"dns": map[string]any{"enable": true, "nameserver": []string{nameserver}, "skip-cert-verify": true}})
			defer cfg.retireDNS()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ips, err := cfg.lookup(ctx, dest)
			if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.39" {
				t.Fatalf("split DNS returned %v, %v", ips, err)
			}
			if destCount.Load() != 1 || (bootCount.Load() == 0) != (mode == "static-host") || unexpected.Load() != 0 {
				t.Fatalf("unexpected upstream usage: encrypted %d, bootstrap %d, unexpected plaintext %d", destCount.Load(), bootCount.Load(), unexpected.Load())
			}
		})
	}
}

func testDNSUpstream(t *testing.T, kind string, base *tls.Config) string {
	t.Helper()
	security := base.Clone()
	respond := func(wire []byte) ([]byte, error) {
		out, _, err := responseForDNS(wire, [4]byte{198, 51, 100, 7})
		return out, err
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "invalid query", 400)
			return
		}
		out, err := respond(body)
		if err != nil {
			http.Error(w, "invalid query", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	})
	serveStream := func(r io.Reader, w io.Writer) {
		wire, err := readDNSFrame(r)
		if err != nil {
			return
		}
		if kind == "quic" && binary.BigEndian.Uint16(wire) != 0 {
			return
		}
		body, err := respond(wire)
		if err != nil {
			return
		}
		_, _ = w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...))
	}
	if kind == "https" {
		srv := httptest.NewTLSServer(handler)
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	if kind == "tcp" || kind == "tls" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if kind == "tls" {
			ln = tls.NewListener(ln, security)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer conn.Close(); conn.SetDeadline(time.Now().Add(4 * time.Second)); serveStream(conn, conn) }()
			}
		}()
		return ln.Addr().String()
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	if kind == "h3" {
		server := &http3.Server{TLSConfig: security, Handler: handler}
		t.Cleanup(func() { server.Close() })
		go server.Serve(pc)
		return pc.LocalAddr().String()
	}
	security.NextProtos = []string{"doq"}
	ln, err := quic.Listen(pc, security, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				str, err := conn.AcceptStream(conn.Context())
				if err != nil {
					return
				}
				serveStream(str, str)
				str.Close()
			}()
		}
	}()
	return pc.LocalAddr().String()
}
