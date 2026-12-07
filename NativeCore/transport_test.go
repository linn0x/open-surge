package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mixedFixture(t testing.TB, dial routeDial) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveMixed(ctx, ln, dial) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("mixed listener failed to stop")
		}
	})
	return ln.Addr()
}

func directTestDial(ctx context.Context, network, address, source string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}
func connectTestTCP(t *testing.T, addr net.Addr) *net.TCPConn {
	t.Helper()
	client, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	t.Cleanup(func() { client.Close() })
	return client.(*net.TCPConn)
}
func mustWrite(t *testing.T, w io.Writer, b []byte) {
	t.Helper()
	if n, err := w.Write(b); err != nil || n != len(b) {
		t.Fatalf("write %d/%d: %v", n, len(b), err)
	}
}
func exact(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return b
}
func socksGreeting(t *testing.T, client net.Conn) {
	t.Helper()
	mustWrite(t, client, []byte{5, 1, 0})
	if got := exact(t, client, 2); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatalf("greeting %v", got)
	}
}
func socksResult(t *testing.T, r io.Reader, code byte) socksAddr {
	t.Helper()
	head := exact(t, r, 4)
	if head[0] != 5 || head[1] != code || head[2] != 0 {
		t.Fatalf("SOCKS response %v; want code %d", head, code)
	}
	addr, err := readSocksAddr(r, head[3])
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestMixedHTTPFreshRouteAndHopHeaders(t *testing.T) {
	const payload = "body from proxy client"
	received := make(chan struct{}, 2)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop") != "" {
			t.Error("hop headers reached origin")
		}
		if r.Host == "wrong.invalid" || r.URL.Path != "/post" {
			t.Errorf("unexpected host/path %s %s", r.Host, r.URL.Path)
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != payload {
			t.Errorf("body %q err %v", b, err)
		}
		w.Header().Set("Connection", "X-Origin-Hop")
		w.Header().Set("X-Origin-Hop", "should-be-stripped")
		fmt.Fprint(w, "ok")
		received <- struct{}{}
	}))
	defer origin.Close()
	var blocked atomic.Bool
	proxy := mixedFixture(t, func(ctx context.Context, network, address, source string) (net.Conn, error) {
		if ctx.Value(inboundKey{}) != "HTTP" || source == "" {
			t.Error("missing HTTP metadata")
		}
		if blocked.Load() {
			return nil, ErrRejected
		}
		return directTestDial(ctx, network, address, source)
	})
	client := connectTestTCP(t, proxy)
	buffer := bufio.NewReader(client)
	request := fmt.Sprintf("POST %s/post HTTP/1.1\r\nHost: wrong.invalid\r\nProxy-Authorization: test\r\nConnection: X-Hop\r\nX-Hop: data\r\nContent-Length: %d\r\n\r\n%s", origin.URL, len(payload), payload)
	for i, want := range []int{200, 502} {
		if i == 1 {
			blocked.Store(true)
		}
		mustWrite(t, client, []byte(request))
		resp, err := http.ReadResponse(buffer, &http.Request{Method: "POST"})
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want || resp.Header.Get("X-Origin-Hop") != "" {
			t.Fatalf("response: %+v", resp)
		}
	}
	if len(received) != 1 {
		t.Fatalf("requests at origin: %d", len(received))
	}
}

func TestMixedTunnelsBufferedEarlyDataAndHalfClose(t *testing.T) {
	for _, protocol := range []string{"CONNECT", "SOCKS5"} {
		t.Run(protocol, func(t *testing.T) {
			server, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			go func() {
				c, err := server.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				body, err := io.ReadAll(c)
				if err == nil {
					_, _ = c.Write(append([]byte("echo: "), body...))
				}
			}()
			proxy := mixedFixture(t, func(ctx context.Context, network, address, source string) (net.Conn, error) {
				if ctx.Value(inboundKey{}) != protocol {
					t.Errorf("missing inbound %s", protocol)
				}
				return directTestDial(ctx, network, address, source)
			})
			client := connectTestTCP(t, proxy)
			buf := bufio.NewReader(client)
			if protocol == "CONNECT" {
				auth := server.Addr().String()
				mustWrite(t, client, []byte("CONNECT "+auth+" HTTP/1.1\r\nHost: "+auth+"\r\n\r\nearly"))
				for {
					line, err := buf.ReadString('\n')
					if err != nil {
						t.Fatal(err)
					}
					if strings.HasPrefix(line, "HTTP/") && !strings.Contains(line, "200") {
						t.Fatal(line)
					}
					if line == "\r\n" {
						break
					}
				}
			} else {
				socksGreeting(t, client)
				target := localSOCKSAddress(server.Addr())
				request := target.appendTo([]byte{5, 1, 0})
				mustWrite(t, client, append(request, []byte("early")...))
				socksResult(t, buf, 0)
			}
			if err = client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			out, err := io.ReadAll(buf)
			if err != nil || string(out) != "echo: early" {
				t.Fatalf("response %q: %v", out, err)
			}
		})
	}
}

func TestMixedSOCKSProtocolFailures(t *testing.T) {
	proxy := mixedFixture(t, func(context.Context, string, string, string) (net.Conn, error) { return nil, ErrRejected })
	unauth := connectTestTCP(t, proxy)
	mustWrite(t, unauth, []byte{5, 1, 2})
	if b := exact(t, unauth, 2); !bytes.Equal(b, []byte{5, 255}) {
		t.Fatalf("bad auth response %v", b)
	}
	for _, tc := range []struct{ cmd, reply byte }{{1, 2}, {2, 7}} {
		client := connectTestTCP(t, proxy)
		socksGreeting(t, client)
		mustWrite(t, client, (socksAddr{"domain.example", 80}).appendTo([]byte{5, tc.cmd, 0}))
		socksResult(t, client, tc.reply)
	}
}

func TestUDPAssociationPinsEndpointAndClosesWithControl(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, addr, err := server.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			server.WriteToUDP(buffer[:n], addr)
		}
	}()
	proxy := mixedFixture(t, directTestDial)
	control := connectTestTCP(t, proxy)
	socksGreeting(t, control)
	mustWrite(t, control, (socksAddr{"0.0.0.0", 0}).appendTo([]byte{5, 3, 0}))
	bind := socksResult(t, control, 0)
	addr, err := net.ResolveUDPAddr("udp4", bind.String())
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	target := localSOCKSAddress(server.LocalAddr())
	frame := target.appendTo([]byte{0, 0, 0})
	for _, payload := range []string{"first", "", "third"} {
		packet := append(frame, []byte(payload)...)
		client.SetDeadline(time.Now().Add(time.Second))
		mustWrite(t, client, packet)
		b := make([]byte, 4096)
		n, err := client.Read(b)
		if err != nil || !bytes.Equal(b[:n], packet) {
			t.Fatalf("UDP relay %x, want %x: %v", b[:n], packet, err)
		}
	}

	other, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetDeadline(time.Now().Add(150 * time.Millisecond))
	mustWrite(t, other, frame)
	b := make([]byte, 4096)
	if _, err = other.Read(b); !errors.Is(err, context.DeadlineExceeded) {
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("second source should be ignored: %v", err)
		}
	}
	client.SetDeadline(time.Now().Add(150 * time.Millisecond))
	fragment := append([]byte(nil), frame...)
	fragment[2] = 1
	mustWrite(t, client, fragment)
	if _, err = client.Read(b); err == nil {
		t.Fatal("fragment was unexpectedly forwarded")
	}
	control.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		probe, err := net.ListenUDP("udp4", addr)
		if err == nil {
			probe.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("association socket remained open")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func BenchmarkMixedHTTPShort(b *testing.B) {
	const body = "local HTTP response"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
	defer origin.Close()
	addr := mixedFixture(b, directTestDial)
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr.String()}), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	b.ReportAllocs()
	for b.Loop() {
		r, err := client.Get(origin.URL)
		if err != nil {
			b.Fatal(err)
		}
		data, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || r.StatusCode != 200 || string(data) != body {
			b.Fatalf("response %d %q: %v", r.StatusCode, data, err)
		}
	}
}

func TestMixedHTTPDisconnectCancelsOnlyOwnedDial(t *testing.T) {
	entered := make(chan string, 2)
	left := make(chan string, 2)
	release := make(chan struct{})
	defer close(release)
	proxy := mixedFixture(t, func(ctx context.Context, _ string, _ string, _ string) (net.Conn, error) {
		label := ctx.Value(httpInfoKey{}).(httpInfo).Agent
		entered <- label
		select {
		case <-ctx.Done():
		case <-release:
		}
		left <- label
		return nil, context.Canceled
	})
	submit := func(label string) net.Conn {
		conn := connectTestTCP(t, proxy)
		mustWrite(t, conn, []byte("GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nUser-Agent: "+label+"\r\n\r\n"))
		select {
		case got := <-entered:
			if got != label {
				t.Fatalf("dial for %s received %s", label, got)
			}
		case <-time.After(time.Second):
			t.Fatal("dial was not admitted")
		}
		return conn
	}
	waitFor := func(want string) {
		select {
		case got := <-left:
			if got != want {
				t.Fatalf("cancelled %s, want %s", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("disconnect did not cancel " + want)
		}
	}
	first := submit("first")
	second := submit("second")
	first.Close()
	waitFor("first")
	second.Close()
	waitFor("second")
}

func TestMixedHTTPFlushesSlowBodies(t *testing.T) {
	for _, mode := range []string{"known-length", "chunked", "event-stream"} {
		t.Run(mode, func(t *testing.T) {
			release := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				switch mode {
				case "known-length":
					w.Header().Set("Content-Length", "2")
				case "event-stream":
					w.Header().Set("Content-Type", "text/event-stream")
				}
				_, _ = io.WriteString(w, "a")
				w.(http.Flusher).Flush()
				<-release
				_, _ = io.WriteString(w, "b")
			}))
			defer origin.Close()
			var once sync.Once
			finish := func() { once.Do(func() { close(release) }) }
			defer finish()

			proxy := mixedFixture(t, directTestDial)
			client := connectTestTCP(t, proxy)
			mustWrite(t, client, []byte("GET "+origin.URL+"/ HTTP/1.1\r\nHost: unused\r\n\r\n"))
			resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if got := string(exact(t, resp.Body, 1)); got != "a" {
				t.Fatalf("first data %q", got)
			}
			finish()
			rest, err := io.ReadAll(resp.Body)
			if err != nil || string(rest) != "b" {
				t.Fatalf("remaining data %q, err %v", rest, err)
			}
		})
	}
}

func TestMixedHTTPKeepAliveRespectsInboundAndRoute(t *testing.T) {
	var atOrigin atomic.Int32
	closed := make(chan string, 8)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atOrigin.Add(1)
		if r.Header.Get("X-Test-Hop") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("hop headers reached origin")
		}
		w.Header().Set("Connection", "X-Origin-Hop")
		w.Header().Set("X-Origin-Hop", "remove")
		fmt.Fprint(w, r.RemoteAddr)
	}))
	origin.Config.ConnState = func(c net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- c.RemoteAddr().String()
		}
	}
	origin.Start()
	defer origin.Close()

	rt, err := newRuntime(routingFixture(t, object{"rules": []string{"URL-REGEX,/blocked$,REJECT", "MATCH,DIRECT"}}), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveRuntimeMixed(ctx, ln, rt) }()
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("mixed listener did not stop")
		}
	}()

	request := func(client net.Conn, reader *bufio.Reader, path string, wantStatus int) string {
		t.Helper()
		mustWrite(t, client, []byte("GET "+origin.URL+path+" HTTP/1.1\r\nHost: unused\r\nConnection: X-Test-Hop\r\nX-Test-Hop: remove\r\nProxy-Authorization: private\r\n\r\n"))
		resp, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("X-Origin-Hop") != "" {
			t.Error("origin hop header reached client")
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != wantStatus {
			t.Fatalf("%s: status %d body %q error %v", path, resp.StatusCode, data, err)
		}
		return string(data)
	}
	first := connectTestTCP(t, ln.Addr())
	reader := bufio.NewReader(first)
	firstPeer := request(first, reader, "/one", 200)
	if next := request(first, reader, "/two", 200); next != firstPeer {
		t.Fatal("same inbound failed to reuse its connection")
	}
	request(first, reader, "/blocked", 502)

	second := connectTestTCP(t, ln.Addr())
	secondPeer := request(second, bufio.NewReader(second), "/three", 200)
	if secondPeer == firstPeer || atOrigin.Load() != 3 {
		t.Fatalf("unexpected peer or request count: %s, %d", secondPeer, atOrigin.Load())
	}
	_ = first.Close()
	select {
	case peer := <-closed:
		if peer != firstPeer {
			t.Fatalf("unrelated upstream closed: %s", peer)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream still open after inbound close")
	}
	_ = second.Close()
}
