package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func h2TestServer(t *testing.T, handler http.HandlerFunc) (PolicyConfig, *atomic.Int32) {
	t.Helper()
	signer := httptest.NewTLSServer(nil)
	cert := signer.TLS.Certificates
	signer.Close()
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: cert, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	accepted := new(atomic.Int32)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				if err := c.(*tls.Conn).Handshake(); err != nil {
					return
				}
				(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: handler})
			}()
		}
	}()
	return PolicyConfig{Type: "h2-connect", Name: "local-peer", Server: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, SkipCertVerify: true, MaxStreams: 2, Username: "user", Password: "pw"}, accepted
}

func TestH2ConnectPoolAndHalfClose(t *testing.T) {
	p, accepted := h2TestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "test.example:80" || r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("user:pw")) {
			w.WriteHeader(407)
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		data, err := io.ReadAll(r.Body)
		if err == nil {
			w.Write(append([]byte("reply "), data...))
		}
	})
	pool := &h2Pool{}
	ctx := context.WithValue(context.Background(), h2PoolKey{}, pool)
	defer pool.retire()
	var streams []net.Conn
	for i := 0; i < 3; i++ {
		c, e := dialH2(ctx, "tcp", "test.example:80", p, (&net.Dialer{}).DialContext)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		streams = append(streams, c)
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("expected two TLS connections for three streams, got %d", got)
	}
	for _, c := range streams {
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e := io.WriteString(c, "data"); e != nil {
			t.Fatal(e)
		}
		if e := c.(interface{ CloseWrite() error }).CloseWrite(); e != nil {
			t.Fatal(e)
		}
		reply, e := io.ReadAll(c)
		if e != nil || string(reply) != "reply data" {
			t.Fatalf("half-close reply %q, %v", reply, e)
		}
		c.Close()
	}
	pool.retire()
	if len(pool.entries) != 0 {
		t.Fatal("superseded pool retained idle connections")
	}
	p.SkipCertVerify = false
	if c, e := dialH2(context.Background(), "tcp", "test.example:80", p, (&net.Dialer{}).DialContext); e == nil {
		c.Close()
		t.Fatal("accepted untrusted server certificate")
	}
}

func TestH2ExtendedCapsules(t *testing.T) {
	// x/net/http2 reads its server-side RFC 8441 opt-in once during package init.
	if os.Getenv("OPENSURGE_TEST_H2_EXTENDED") != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "-test.run", "^TestH2ExtendedCapsules$")
		cmd.Env = append(os.Environ(), "OPENSURGE_TEST_H2_EXTENDED=1", "GODEBUG="+os.Getenv("GODEBUG")+",http2xconnect=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	p, _ := h2TestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(":protocol") != "connect-udp" || r.Header.Get("Capsule-Protocol") != "?1" || r.URL.EscapedPath() != "/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		// Ignore an unknown capsule and an unrecognized datagram context.
		w.Write([]byte{1, 2, 22, 33, 0, 1, 3})
		var buf [4096]byte
		for {
			n, e := r.Body.Read(buf[:])
			if n > 0 {
				w.Write(buf[:n])
				w.(http.Flusher).Flush()
			}
			if e != nil {
				return
			}
		}
	})
	peer := (&net.Dialer{}).DialContext
	if _, err := dialH2(context.Background(), "udp", "[2001:db8::1]:53", p, peer); err == nil {
		t.Fatal("UDP must be explicitly enabled")
	}
	p.UDP = true
	conn, err := dialH2(context.Background(), "udp", "[2001:db8::1]:53", p, peer)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	for _, size := range []int{0, 1, 128, 12000} {
		data := []byte(strings.Repeat("d", size))
		if n, e := conn.Write(data); e != nil || n != size {
			t.Fatalf("write %d: %v", n, e)
		}
		out := make([]byte, size+1)
		n, e := conn.Read(out)
		if e != nil || !bytes.Equal(out[:n], data) {
			t.Fatalf("read %d/%d: %v", n, size, e)
		}
	}
}

func TestH2PoolRetirementDuringDial(t *testing.T) {
	p, _ := h2TestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		io.Copy(io.Discard, r.Body)
	})
	pool := &h2Pool{}
	started, proceed := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		ctx := context.WithValue(context.Background(), h2PoolKey{}, pool)
		c, err := dialH2(ctx, "tcp", "example.test:80", p, func(ctx context.Context, network, address string) (net.Conn, error) {
			close(started)
			<-proceed
			return (&net.Dialer{}).DialContext(ctx, network, address)
		})
		if c != nil {
			c.Close()
		}
		finished <- err
	}()
	<-started
	pool.retire()
	close(proceed)
	if err := <-finished; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired pool published a handshake: %v", err)
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.entries) != 0 {
		t.Fatalf("retired pool has %d peers", len(pool.entries))
	}
}

func TestH2PoolStaleTimer(t *testing.T) {
	p, accepted := h2TestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		io.Copy(io.Discard, r.Body)
	})
	pool := &h2Pool{}
	ctx := context.WithValue(context.Background(), h2PoolKey{}, pool)
	t.Cleanup(pool.retire)
	interval := func() (*h2Peer, *h2Idle) {
		c, err := dialH2(ctx, "tcp", "example.test:80", p, (&net.Dialer{}).DialContext)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		pool.mu.Lock()
		defer pool.mu.Unlock()
		for peer := range pool.entries {
			return peer, peer.idle
		}
		t.Fatal("idle peer missing")
		return nil, nil
	}
	peer, old := interval()
	same, current := interval()
	if peer != same || old == nil || current == nil || old == current {
		t.Fatal("expected two idle intervals on one connection")
	}
	pool.expire(peer, old)
	if _, ok := pool.entries[peer]; !ok {
		t.Fatal("stale timer closed a reused connection")
	}
	if _, e := pool.acquire(ctx, p, net.JoinHostPort(p.Server, strconv.Itoa(p.Port)), (&net.Dialer{}).DialContext); e != nil {
		t.Fatal(e)
	}
	// acquire normally reserves a subsequent RoundTrip. Release the reservation
	// through the same path as a setup error, then retire the underlying socket.
	pool.release(peer, false)
	if accepted.Load() != 1 {
		t.Fatal("stale callback forced a fresh TLS connection")
	}
}

func TestH2PoolConcurrentDrain(t *testing.T) {
	p, _ := h2TestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		data, err := io.ReadAll(r.Body)
		if err == nil {
			w.Write(data)
		}
	})
	pool := &h2Pool{}
	ctx := context.WithValue(context.Background(), h2PoolKey{}, pool)
	t.Cleanup(pool.retire)
	const clients = 12
	errs := make(chan error, clients)
	var arrived sync.WaitGroup
	arrived.Add(clients)
	resume := make(chan struct{})
	for i := 0; i < clients; i++ {
		go func() {
			var firstErr error
			for round := 0; round < 6; round++ {
				c, err := dialH2(ctx, "tcp", "example.test:80", p, (&net.Dialer{}).DialContext)
				if err != nil {
					firstErr = err
					break
				}
				if round == 5 {
					arrived.Done()
					<-resume
				}
				c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = io.WriteString(c, "concurrent"); err == nil {
					err = c.(interface{ CloseWrite() error }).CloseWrite()
				}
				if err == nil {
					var data []byte
					data, err = io.ReadAll(c)
					if string(data) != "concurrent" && err == nil {
						err = errors.New("lost response during retire")
					}
				}
				c.Close()
				if err != nil {
					firstErr = err
					if round == 5 {
						errs <- firstErr
						return
					}
					break
				}
			}
			if firstErr != nil {
				arrived.Done()
			}
			errs <- firstErr
		}()
	}
	arrived.Wait()
	pool.retire()
	pool.mu.Lock()
	for peer := range pool.entries {
		if peer.streams < 1 || peer.streams > p.MaxStreams {
			t.Errorf("invalid stream count %d", peer.streams)
		}
	}
	pool.mu.Unlock()
	close(resume)
	for i := 0; i < clients; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if c, err := dialH2(ctx, "tcp", "example.test:80", p, (&net.Dialer{}).DialContext); !errors.Is(err, net.ErrClosed) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("new stream after retirement: %v", err)
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.entries) != 0 {
		t.Errorf("retirement retained %d peers", len(pool.entries))
	}
}
