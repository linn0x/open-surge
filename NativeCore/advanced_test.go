package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	singtls "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/common/uot"
)

type testTLS struct{ wireTLS }

func (t testTLS) Start() error                            { return nil }
func (t testTLS) Close() error                            { return nil }
func (t testTLS) Server(c net.Conn) (singtls.Conn, error) { return tls.Server(c, t.cfg), nil }

type advancedEcho struct{}

func TestAdvancedAlreadyCancelledSkipsDial(t *testing.T) {
	policy := PolicyConfig{Name: "node", Type: "tuic", Server: "127.0.0.1", Port: 443, UUID: uuid.Must(uuid.NewV4()).String(), Password: "fixture"}
	pool := &advancedPool{}
	defer pool.retire()
	for _, parent := range []context.Context{context.Background(), context.WithValue(context.Background(), advancedPoolKey{}, pool)} {
		ctx, cancel := context.WithCancel(parent)
		cancel()
		conn, err := advancedDial(ctx, "tcp", "127.0.0.1:80", policy, func(context.Context, string, string) (net.Conn, error) {
			t.Error("already cancelled request attempted a physical dial")
			return nil, net.ErrClosed
		})
		if conn != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("already cancelled open: conn=%v error=%v", conn, err)
		}
	}
	if pool.starting != nil || len(pool.entries) != 0 {
		t.Fatal("already cancelled request started a pooled peer")
	}
}

func TestAdvancedPoolReapsWithoutBlockingOtherNodes(t *testing.T) {
	stopping, exited := make(chan struct{}), make(chan struct{})
	stale := &advancedEntry{name: "stale", streams: 1, dead: true, cancel: func() { close(stopping) }, xray: &xrayWorker{done: exited}}
	healthy := &advancedEntry{name: "healthy", cancel: func() {}}
	pool := &advancedPool{entries: map[string]*advancedEntry{"stale": stale, "healthy": healthy}}
	defer pool.retire()
	defer close(exited)
	cleaned := make(chan struct{})
	go func() { pool.release(stale); close(cleaned) }()
	<-stopping
	acquired := make(chan *advancedEntry, 1)
	go func() {
		entry, _ := pool.acquire(context.Background(), PolicyConfig{Name: "healthy"}, nil)
		acquired <- entry
	}()
	select {
	case entry := <-acquired:
		if entry != healthy {
			t.Fatal("lost unrelated pooled session")
		}
		pool.release(entry)
	case <-time.After(time.Second):
		t.Fatal("unrelated node waited for a helper process to exit")
	}
	select {
	case <-cleaned:
		t.Fatal("release completed before its helper exited")
	default:
	}
}

type cancellableTestPeer struct {
	quicPeer
	started chan struct{}
	closed  bool
}

func (p *cancellableTestPeer) DialConn(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
	close(p.started)
	<-ctx.Done()
	return nil, ctx.Err()
}
func (p *cancellableTestPeer) CloseWithError(error) error { p.closed = true; return nil }

func TestAdvancedPoolCancelledStreamKeepsSharedPeer(t *testing.T) {
	peer := &cancellableTestPeer{started: make(chan struct{})}
	entry := &advancedEntry{name: "node", cancel: func() {}, quic: peer, quicOpen: make(chan struct{}, 1)}
	pool := &advancedPool{entries: map[string]*advancedEntry{"node": entry}}
	defer pool.retire()
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), advancedPoolKey{}, pool))
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := advancedDial(ctx, "tcp", "127.0.0.1:80", PolicyConfig{Type: "tuic", Name: "node"}, nil)
		done <- err
	}()
	<-peer.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled stream returned %v", err)
	}
	entry.quicOpen <- struct{}{}
	defer func() { <-entry.quicOpen }()
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if peer.closed || pool.entries["node"] != entry || entry.dead || entry.streams != 0 {
		t.Fatal("one cancelled stream invalidated its shared session")
	}
}

func TestPooledTUICCancelledCallersLeaveSilentPeer(t *testing.T) {
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	pool := &advancedPool{}
	defer pool.retire()
	shared := context.WithValue(context.Background(), advancedPoolKey{}, pool)
	request, cancel := context.WithCancel(shared)
	defer cancel()
	policy := PolicyConfig{Name: "silent", Type: "tuic", UUID: uuid.Must(uuid.NewV4()).String(),
		Server: "127.0.0.1", Port: sink.LocalAddr().(*net.UDPAddr).Port, Password: "fixture", SkipCertVerify: true}
	const callers = 16
	results := make(chan error, callers)
	var carriers atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		carriers.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	open := func() {
		conn, err := advancedDial(request, "tcp", "127.0.0.1:19573", policy, dial)
		if conn != nil {
			conn.Close()
		}
		results <- err
	}
	go open()
	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	packet := make([]byte, 2048)
	if _, _, err := sink.ReadFrom(packet); err != nil {
		t.Fatal(err)
	}
	pool.mu.Lock()
	entry := pool.entries[policy.Name]
	pool.mu.Unlock()
	// End the silent physical handshake when the test is done.
	defer func() {
		entry.cancel()
		entry.quicOpen <- struct{}{}
		<-entry.quicOpen
		pool.mu.Lock()
		defer pool.mu.Unlock()
		if entry.streams != 0 {
			t.Errorf("finished handshake retained %d callers", entry.streams)
		}
	}()
	for i := 1; i < callers; i++ {
		go open()
	}
	for until := time.Now().Add(time.Second); ; {
		pool.mu.Lock()
		count := entry.streams
		pool.mu.Unlock()
		if count == callers {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("only %d/%d requests admitted", count, callers)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	deadline := time.After(time.Second)
	for range callers {
		select {
		case err := <-results:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled opening returned %v", err)
			}
		case <-deadline:
			t.Fatal("cancelled callers waited for the QUIC handshake timeout")
		}
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if entry.streams != 1 || carriers.Load() != 1 {
		t.Fatalf("silent peer has %d borrowers and %d physical dials", entry.streams, carriers.Load())
	}
}

func (advancedEcho) NewConnectionEx(_ context.Context, stream net.Conn, _, dest M.Socksaddr, done N.CloseHandlerFunc) {
	defer stream.Close()
	if dest == uot.RequestDestination(uot.Version) {
		request, err := uot.ReadRequest(stream)
		if err != nil {
			return
		}
		stream = uot.NewConn(stream, *request)
	}
	_, err := io.Copy(stream, stream)
	if done != nil {
		done(err)
	}
}
func (advancedEcho) NewPacketConnectionEx(_ context.Context, packet N.PacketConn, _, _ M.Socksaddr, done N.CloseHandlerFunc) {
	defer packet.Close()
	for {
		b := buf.NewPacket()
		dest, err := packet.ReadPacket(b)
		if err != nil {
			b.Release()
			if done != nil {
				done(err)
			}
			return
		}
		if err = packet.WritePacket(b, dest); err != nil {
			return
		}
	}
}

func TestAdvancedWireRoundTrip(t *testing.T) {
	signer := httptest.NewTLSServer(nil)
	certs := signer.TLS.Certificates
	signer.Close()
	for _, protocol := range []string{"anytls", "hysteria2", "tuic"} {
		t.Run(protocol, func(t *testing.T) {
			security := testTLS{wireTLS{&tls.Config{Certificates: certs, NextProtos: []string{"h3"}}}}
			id := uuid.Must(uuid.NewV4())
			p := PolicyConfig{Type: protocol, Server: "127.0.0.1", Password: "fixture", UUID: id.String(), SkipCertVerify: true, UDP: true}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if protocol == "anytls" {
				server, err := anytls.NewService(anytls.ServiceConfig{PaddingScheme: padding.DefaultPaddingScheme, Users: []anytls.User{{Name: "fixture", Password: p.Password}}, Handler: advancedEcho{}, Logger: logger.NOP()})
				if err != nil {
					t.Fatal(err)
				}
				listener, err := tls.Listen("tcp", "127.0.0.1:0", security.cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				p.Port = listener.Addr().(*net.TCPAddr).Port
				go func() {
					for {
						c, err := listener.Accept()
						if err != nil {
							return
						}
						go func() { defer c.Close(); _ = server.NewConnection(ctx, c, M.Socksaddr{}, nil) }()
					}
				}()
			} else {
				pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				p.Port = pc.LocalAddr().(*net.UDPAddr).Port
				var server interface {
					Start(net.PacketConn) error
					Close() error
				}
				if protocol == "hysteria2" {
					s, e := hysteria2.NewService[string](hysteria2.ServiceOptions{Context: ctx, Logger: logger.NOP(), TLSConfig: security, Handler: advancedEcho{}, UDPTimeout: time.Minute})
					if e != nil {
						t.Fatal(e)
					}
					s.UpdateUsers([]string{"fixture"}, []string{p.Password})
					server = s
				} else {
					s, e := tuic.NewService[string](tuic.ServiceOptions{Context: ctx, Logger: logger.NOP(), TLSConfig: security, Handler: advancedEcho{}, UDPTimeout: time.Minute})
					if e != nil {
						t.Fatal(e)
					}
					s.UpdateUsers([]string{"fixture"}, [][16]byte{id}, []string{p.Password})
					server = s
				}
				if err = server.Start(pc); err != nil {
					t.Fatal(err)
				}
				defer server.Close()
			}
			if protocol == "tuic" {
				t.Run("cancel-during-shared-handshake", func(t *testing.T) {
					checkCancelledTUICHandshake(t, ctx, p)
				})
			}
			t.Run("ipv4-only-hostname", func(t *testing.T) {
				node := p
				node.Name, node.Server, node.IPVersion = "peer", "quic-node.invalid", "v4-only"
				cfg := routingFixture(t, map[string]any{
					"proxies": []PolicyConfig{node}, "hosts": map[string]string{node.Server: "::1,127.0.0.1"},
				})
				defer cfg.advancedSessions.retire()
				deadline, stop := context.WithTimeout(ctx, 4*time.Second)
				defer stop()
				conn, err := cfg.Dial(deadline, "tcp", "remote.invalid:1234", node.Name)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				end, _ := deadline.Deadline()
				_ = conn.SetDeadline(end)
				if _, err := conn.Write([]byte("echo")); err != nil {
					t.Fatal(err)
				}
				var reply [4]byte
				if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "echo" {
					t.Fatalf("domain endpoint: %q %v", reply, err)
				}
			})
			for _, network := range []string{"tcp", "udp"} {
				t.Run(network, func(t *testing.T) {
					timeout, stop := context.WithTimeout(ctx, 4*time.Second)
					defer stop()
					c, err := advancedDial(timeout, network, "127.0.0.1:19573", p, (&net.Dialer{}).DialContext)
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(3 * time.Second))
					const msg = "protocol round trip"
					if _, err = c.Write([]byte(msg)); err != nil {
						t.Fatal(err)
					}
					response := make([]byte, len(msg))
					if _, err = io.ReadFull(c, response); err != nil || string(response) != msg {
						t.Fatalf("%q: %v", response, err)
					}
				})
			}
		})
	}
}

// The shared QUIC client establishes its carrier using the peer lifetime.
// Cancel just before the real handshake and then reuse that carrier for echo.
func checkCancelledTUICHandshake(t *testing.T, ctx context.Context, p PolicyConfig) {
	t.Helper()
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			pool := &advancedPool{}
			defer pool.retire()
			policy := p
			policy.Name = "shared-tuic"
			shared := context.WithValue(ctx, advancedPoolKey{}, pool)
			request, cancelRequest := context.WithCancel(shared)
			defer cancelRequest()
			var carriers atomic.Int32
			dial := func(carrier context.Context, network, address string) (net.Conn, error) {
				if carriers.Add(1) == 1 {
					cancelRequest()
				}
				return (&net.Dialer{}).DialContext(carrier, network, address)
			}
			const target = "127.0.0.1:19573"
			late, err := advancedDial(request, network, target, policy, dial)
			if late != nil {
				late.Close()
			}
			if late != nil || !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled request obtained a stream or wrong error: %v", err)
			}
			timeout, stop := context.WithTimeout(shared, 4*time.Second)
			defer stop()
			conn, err := advancedDial(timeout, network, target, policy, dial)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			mustWrite(t, conn, []byte("still available"))
			if got := string(exact(t, conn, 15)); got != "still available" || carriers.Load() != 1 {
				t.Fatalf("expected the same working peer: %q, carriers=%d", got, carriers.Load())
			}
		})
	}
}
