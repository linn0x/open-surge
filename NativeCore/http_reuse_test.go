package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type delayedHTTPWrite struct {
	*delayedRead
	writing chan struct{}
}

func (w *delayedHTTPWrite) Write(b []byte) (int, error) {
	close(w.writing)
	<-w.resume
	return len(b), nil
}

// Exercise the same eight key comparisons as HTTPOriginLease against the
// transport factory. A matching key permits reuse even if the peer later
// requires the transport to open a different socket.
func TestHTTPPoolOriginKey(t *testing.T) {
	configs := []*CoreConfig{{}, {}}
	authorities := []string{"one.test", "two.test"}
	addresses := []string{"127.0.0.1:80", "127.0.0.2:80"}
	for g, cfg := range configs {
		for h, authority := range authorities {
			for a, address := range addresses {
				t.Run(fmt.Sprintf("generation%d/authority%d/address%d", g, h, a), func(t *testing.T) {
					var pool httpClientPool
					defer pool.close()
					first, err := pool.forOrigin(configs[0], authorities[0], addresses[0], t.Context())
					if err != nil {
						t.Fatal(err)
					}
					next, err := pool.forOrigin(cfg, authority, address, t.Context())
					if err != nil {
						t.Fatal(err)
					}
					wantReuse := g == 0 && h == 0 && a == 0
					if (next == first) != wantReuse {
						t.Fatalf("transport reused = %t, want %t", next == first, wantReuse)
					}
				})
			}
		}
	}
}

func TestPooledHTTPArchiveIncludesAdmittedIO(t *testing.T) {
	rt, err := newRuntime(routingFixture(t, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	raw := &delayedHTTPWrite{delayedRead: &delayedRead{Conn: a, entered: make(chan struct{}), resume: make(chan struct{})}, writing: make(chan struct{})}
	wire := &httpOriginConn{Conn: raw}
	// The standard library starts its first read before GotConn, while idle.
	go func() { _, _ = wire.Read(make([]byte, 8)) }()
	<-raw.entered
	ctx, cancel := context.WithCancel(context.Background())
	f := &flow{runtime: rt, id: "leased"}
	lease := &httpFlowLease{Conn: a, flow: f, cancel: cancel}
	f.Conn = lease
	if !lease.bind(wire) {
		t.Fatal("flow was not bound")
	}
	go func() { _, _ = wire.Write([]byte("payload")) }()
	<-raw.writing
	done := make(chan struct{})
	go func() { _ = f.Close(); close(done) }()
	<-ctx.Done()
	select {
	case <-done:
		t.Fatal("flow archived before admitted socket I/O returned")
	default:
	}
	close(raw.resume)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("close did not complete")
	}
	records := rt.recentSnapshot()
	if len(records) != 1 || records[0]["upload"] != int64(7) || records[0]["download"] != int64(2) {
		t.Fatalf("incorrect archived wire counts: %v", records)
	}
}

func TestHTTPPoolResolvesSelectionAndIsolatesFlowCancellation(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Client", r.RemoteAddr)
		if r.URL.Path == "/wait" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	settings := map[string]any{
		"proxy-groups": []GroupConfig{{Name: "Pick", Type: "select", Proxies: []string{"DIRECT", "REJECT"}}},
		"rules":        []string{"MATCH,Pick"},
	}
	rt, err := newRuntime(routingFixture(t, settings), "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	var pool httpClientPool
	defer pool.close()
	get := func(path string) (*http.Response, error) {
		req, e := http.NewRequestWithContext(t.Context(), "GET", server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		return pool.roundTrip(req, rt, "")
	}
	active := func() *flow {
		rt.mu.RLock()
		defer rt.mu.RUnlock()
		if len(rt.active) != 1 {
			t.Fatalf("expected one active flow, got %d", len(rt.active))
		}
		for _, f := range rt.active {
			return f
		}
		return nil
	}
	consume := func(resp *http.Response) {
		t.Helper()
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil || string(b) != "ok" {
			t.Fatalf("response %q: %v", b, e)
		}
	}
	resp, err := get("/")
	if err != nil {
		t.Fatal(err)
	}
	old := active()
	firstPeer := resp.Header.Get("X-Client")
	consume(resp)
	if err = rt.choose("Pick", "REJECT"); err != nil {
		t.Fatal(err)
	}
	if _, err = get("/denied"); !errors.Is(err, ErrRejected) {
		t.Fatalf("selected REJECT: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("rejected request reached origin")
	}
	if err = rt.choose("Pick", "DIRECT"); err != nil {
		t.Fatal(err)
	}
	next, err := get("/wait")
	if err != nil {
		t.Fatal(err)
	}
	if peer := next.Header.Get("X-Client"); peer != firstPeer {
		t.Fatalf("direct origin socket changed: %q vs %q", peer, firstPeer)
	}
	if current := active(); current == old {
		t.Fatal("second request reused first flow record")
	}
	// A delayed controller handle for the old flow cannot close the next one.
	_ = old.Conn.Close()
	close(release)
	consume(next)
	if err = rt.reload(routingFixture(t, settings)); err != nil {
		t.Fatal(err)
	}
	last, err := get("/")
	if err != nil {
		t.Fatal(err)
	}
	if last.Header.Get("X-Client") == firstPeer {
		t.Fatal("new configuration reused retired origin socket")
	}
	consume(last)
	records := rt.recentSnapshot()
	var sent, received int64
	for _, record := range records {
		if record["status"] == "Completed" && (record["upload"].(int64) == 0 || record["download"].(int64) == 0) {
			t.Fatalf("unmetered request: %v", record)
		}
		sent += record["upload"].(int64)
		received += record["download"].(int64)
	}
	if len(records) != 4 || sent != atomic.LoadInt64(&rt.up) || received != atomic.LoadInt64(&rt.down) {
		t.Fatalf("per-request and global counters disagree: %v", records)
	}
}

func TestHTTPPoolCloseInterruptsOriginAwaitingHeaders(t *testing.T) {
	entered := make(chan struct{})
	stop := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer origin.Close()
	defer close(stop)
	rt, err := newRuntime(routingFixture(t, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	var pool httpClientPool
	defer pool.close()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", origin.URL, nil)
	done := make(chan error, 1)
	go func() {
		resp, err := pool.roundTrip(req, rt, "")
		if resp != nil {
			resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach origin")
	}
	rt.mu.RLock()
	var current *flow
	for _, f := range rt.active {
		current = f
	}
	rt.mu.RUnlock()
	if current == nil {
		t.Fatal("waiting request not registered")
	}
	closed := make(chan error, 1)
	go func() { closed <- current.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("flow cancel did not unblock its admitted read")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled round trip succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origin request did not exit")
	}
	rows := rt.recentSnapshot()
	if len(rows) != 1 || rows[0]["upload"].(int64) <= 0 {
		t.Fatalf("lost sent header bytes: %v", rows)
	}
}
