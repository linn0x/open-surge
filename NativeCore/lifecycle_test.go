package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The peer has delivered bytes, but the goroutine has not accounted for them
// yet. This makes the Archive-before-FinishIO counterexample deterministic.
type delayedRead struct {
	net.Conn
	entered, closed, resume chan struct{}
}

func (d *delayedRead) Read(b []byte) (int, error) {
	close(d.entered)
	<-d.resume
	return copy(b, "ok"), io.EOF
}
func (d *delayedRead) Close() error { close(d.closed); return d.Conn.Close() }

func TestArchiveWaitsForAdmittedIO(t *testing.T) {
	cfg := routingFixture(t, nil)
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close()
	underlying := &delayedRead{Conn: a, entered: make(chan struct{}), closed: make(chan struct{}), resume: make(chan struct{})}
	f := &flow{Conn: underlying, id: "1", runtime: rt}
	rt.active[f.id] = f
	go f.Read(make([]byte, 2))
	<-underlying.entered
	var group sync.WaitGroup
	for i := 0; i < 4; i++ {
		group.Add(1)
		go func() { defer group.Done(); rt.Close() }()
	}
	<-underlying.closed
	if n, e := f.Write([]byte("late")); n != 0 || !errors.Is(e, net.ErrClosed) {
		t.Fatalf("write after sealing: %d %v", n, e)
	}
	close(underlying.resume)
	group.Wait()
	if recent := rt.recentSnapshot(); len(rt.active) != 0 || len(recent) != 1 || recent[0]["download"].(int64) != 2 || rt.down != 2 {
		t.Fatalf("final accounting: %#v", recent)
	}
	if _, err = rt.Dial(context.Background(), "tcp", "127.0.0.1:7", ""); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestStopCancelsPendingHandshake(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := routingFixture(t, object{"proxies": []object{{"name": "slow", "type": "http", "server": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port}}, "rules": []string{"MATCH,slow"}})
	r, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		c, e := r.Dial(context.Background(), "tcp", "echo.test:80", "")
		if c != nil {
			c.Close()
		}
		result <- e
	}()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	finished := make(chan struct{})
	go func() { r.Close(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("hung handshake prevented shutdown")
	}
	if <-result == nil || len(r.active) != 0 {
		t.Fatal("published connection after shutdown")
	}
}

func TestRuleScriptInputsAndTimeout(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "policy.js"), []byte(`$done({matched: $argument==="ok" && $request.hostname==="fixture.test" && $request.url.endsWith("/probe") && $request.dnsResult.v4Addresses[0]==="127.0.0.1"});`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "loop.js"), []byte("for (;;) {}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := routingFixture(t, object{"profile-directory": dir, "hosts": object{"fixture.test": "127.0.0.1"},
		"rule-scripts": object{"loop": object{"path": "loop.js", "timeout": 0.02}, "gate": object{"path": "policy.js", "argument": "ok"}},
		"rules":        []string{"SCRIPT,loop,REJECT", "SCRIPT,gate,REJECT,requires-resolve", "MATCH,DIRECT"}})
	for _, path := range []string{"/probe", "/other"} {
		ctx := context.WithValue(context.Background(), httpInfoKey{}, httpInfo{URL: "http://fixture.test" + path, Agent: "fixture"})
		d, err := cfg.Decide(ctx, RouteInput{Host: "fixture.test", Port: 80, Network: "tcp", Protocol: "HTTP"}, "rule", nil)
		if err != nil || (d.Leaf == "REJECT") != strings.HasSuffix(path, "probe") {
			t.Fatal(d, err)
		}
	}
}
