package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	quic "github.com/sagernet/quic-go"
	packetio "github.com/sagernet/sing/common/bufio"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Opt-in reference-binary test. Each peer runs only on an ephemeral loopback
// port and uses a disposable profile, PSK, and echo target.
func TestSnellOfficialServer(t *testing.T) {
	server, helper := os.Getenv("OPEN_SURGE_SNELL_REFERENCE"), os.Getenv("OPEN_SURGE_SNELL_HELPER")
	if server == "" || helper == "" {
		t.Skip("set paths to the official Snell server and built adapter")
	}
	version, err := strconv.Atoi(os.Getenv("OPEN_SURGE_SNELL_VERSION"))
	if err != nil || version < 4 || version > 6 {
		t.Fatal("set OPEN_SURGE_SNELL_VERSION to 4, 5 or 6")
	}
	modes := []string{"", "http-obfs"}
	if version == 6 {
		modes = []string{"default", "unshaped", "unsafe-raw"}
	}
	for _, mode := range modes {
		t.Run(fmt.Sprintf("v%d-%s", version, mode), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			address := freeForwardAddress(t)
			psk := "disposable-interop-test-secret"
			p := PolicyConfig{Type: "snell", Version: version, PSK: psk}
			config := "[snell-server]\nlisten = " + address + "\npsk = " + psk + "\n"
			if version == 6 {
				config += "mode = " + mode + "\n"
				p.SnellMode = mode
			} else if mode != "" {
				config += "obfs = http\n"
				p.Obfs = "http"
				p.ObfsHost = "localhost"
			}
			file := filepath.Join(t.TempDir(), "snell.conf")
			if e := os.WriteFile(file, []byte(config), 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.CommandContext(ctx, server, "-c", file)
			var logs bytes.Buffer
			cmd.Stdout = &logs
			cmd.Stderr = &logs
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				cancel()
				cmd.Wait()
				if t.Failed() {
					t.Log(logs.String())
				}
			}()
			var dial net.Dialer
			for attempt := 0; ; attempt++ {
				c, e := dial.DialContext(ctx, "tcp", address)
				if e == nil {
					c.Close()
					break
				}
				if attempt > 75 {
					t.Fatalf("server did not start: %v", e)
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Run("reuse", func(t *testing.T) { verifySnellReuse(t, ctx, helper, address, p) })
			if version == 5 && mode == "" {
				t.Run("real-quic", func(t *testing.T) { verifySnellQUIC(t, ctx, helper, address, p) })
			}
			for _, network := range []string{"tcp", "udp"} {
				t.Run(network, func(t *testing.T) {
					var target string
					if network == "tcp" {
						l, e := net.Listen("tcp4", "127.0.0.1:0")
						if e != nil {
							t.Fatal(e)
						}
						defer l.Close()
						target = l.Addr().String()
						go func() {
							c, e := l.Accept()
							if e != nil {
								return
							}
							defer c.Close()
							io.Copy(c, c)
						}()
					} else {
						l, e := net.ListenPacket("udp4", "127.0.0.1:0")
						if e != nil {
							t.Fatal(e)
						}
						defer l.Close()
						target = l.LocalAddr().String()
						go func() {
							buf := make([]byte, 65535)
							for {
								n, peer, e := l.ReadFrom(buf)
								if e != nil {
									return
								}
								l.WriteTo(buf[:n], peer)
							}
						}()
					}
					raw, e := dial.DialContext(ctx, "tcp", address)
					if e != nil {
						t.Fatal(e)
					}
					c, e := startSnellAdapter(ctx, helper, network, target, p, raw)
					if e != nil {
						t.Fatal(e)
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(4 * time.Second))
					size := 20000
					if network == "udp" {
						size = 700
					}
					for i := 0; i < 2; i++ {
						b := bytes.Repeat([]byte{byte(65 + i)}, size)
						if _, e = c.Write(b); e != nil {
							t.Fatal(e)
						}
						got := make([]byte, len(b))
						if _, e = io.ReadFull(c, got); e != nil {
							t.Fatal(e)
						}
						if !bytes.Equal(b, got) {
							t.Fatal("incorrect relayed payload")
						}
					}
				})
			}
		})
	}
}

func verifySnellQUIC(t *testing.T, ctx context.Context, helper, server string, p PolicyConfig) {
	t.Helper()
	ca := httptest.NewTLSServer(nil)
	certs := ca.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	ca.Close()
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: certs, NextProtos: []string{"test-quic"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, e := l.Accept(ctx)
		if e != nil {
			return
		}
		s, e := c.AcceptStream(ctx)
		if e == nil {
			io.Copy(s, s)
			s.Close()
		}
	}()
	dial := new(net.Dialer)
	raw, err := dial.DialContext(ctx, "udp", server)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := startSnellAdapter(ctx, helper, "quic", l.Addr().String(), p, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := quic.Dial(short, packetio.NewUnbindPacketConn(flow), raw.RemoteAddr(), &tls.Config{RootCAs: roots, ServerName: "example.com", NextProtos: []string{"test-quic"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	s, err := c.OpenStreamSync(short)
	if err != nil {
		t.Fatal(err)
	}
	s.SetDeadline(time.Now().Add(time.Second))
	want := bytes.Repeat([]byte("quic"), 1500)
	if _, err = s.Write(want); err != nil {
		t.Fatal(err)
	}
	s.Close()
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("QUIC stream got %d bytes, %v", len(got), err)
	}
}

// Count accepted upstream sockets separately from logical streams. An echo
// target closes after a fixed frame so both ends finish each reusable request.
func verifySnellReuse(t *testing.T, ctx context.Context, helper, server string, policy PolicyConfig) {
	t.Helper()
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				var payload [16]byte
				if _, err := io.ReadFull(c, payload[:]); err == nil {
					c.Write(payload[:])
				}
			}()
		}
	}()
	var carriers atomic.Int64
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err == nil {
			carriers.Add(1)
		}
		return c, err
	}
	var pool snellPool
	defer pool.retire()
	policy.Name = "fixture"
	open := func() (net.Conn, error) { return pool.dial(ctx, helper, target.Addr().String(), server, policy, dial) }
	exchange := func(c net.Conn, b byte) error {
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		payload := bytes.Repeat([]byte{b}, 16)
		if _, err := c.Write(payload); err != nil {
			return err
		}
		got, err := io.ReadAll(c)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			return fmt.Errorf("unexpected %x", got)
		}
		return nil
	}
	for i := 0; i < 3; i++ {
		c, e := open()
		if e != nil {
			t.Fatal(e)
		}
		if err := exchange(c, byte(97+i)); err != nil {
			t.Fatal(err)
		}
	}
	if n := carriers.Load(); n != 1 {
		t.Fatalf("3 consecutive flows opened %d carrier sockets", n)
	}
	var live []net.Conn
	for i := 0; i < 4; i++ {
		c, e := open()
		if e != nil {
			t.Fatal(e)
		}
		live = append(live, c)
	}
	worker := pool.workers[policy.Name]
	pool.retire()
	if _, e := open(); !errors.Is(e, net.ErrClosed) {
		t.Fatalf("retired configuration admitted a flow: %v", e)
	}
	results := make(chan error, len(live))
	for i, c := range live {
		go func() { results <- exchange(c, byte(65+i)) }()
	}
	for range live {
		if e := <-results; e != nil {
			t.Fatal(e)
		}
	}
	select {
	case <-worker.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("retired worker still running")
	}
	if n := carriers.Load(); n != 4 {
		t.Fatalf("four overlapping flows used %d carriers", n)
	}
}
