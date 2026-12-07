package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func freeForwardAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}
func forwardTestConfig(t *testing.T, listen, target, policy string, usesRule bool) *CoreConfig {
	t.Helper()
	_, port, _ := net.SplitHostPort(listen)
	rules := []string{"MATCH,REJECT"}
	if usesRule {
		rules = []string{"IN-PORT," + port + ",DIRECT", "MATCH,REJECT"}
	}
	mixed := freeForwardAddress(t)
	_, mixedStr, _ := net.SplitHostPort(mixed)
	mixedPort, _ := strconv.Atoi(mixedStr)
	data, _ := json.Marshal(map[string]any{"mixed-port": mixedPort, "port-forwarding": []portForward{{Listen: listen, Target: target, Policy: policy}}, "rules": rules})
	cfg, err := parseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func forwardEcho(t *testing.T, label string) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, label)
				b, err := io.ReadAll(c)
				if err == nil {
					c.Write(b)
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestPortForwardRulesAndReload(t *testing.T) {
	first, second := forwardEcho(t, "A"), forwardEcho(t, "B")
	listen := freeForwardAddress(t)
	cfg := forwardTestConfig(t, listen, first, "", true)
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	bound, err := bindForwards(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	finished := make(chan error, 1)
	go func() { finished <- serveForward(ctx, listen, bound[listen], rt) }()
	defer func() {
		stop()
		select {
		case err := <-finished:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("port listener did not stop")
		}
	}()
	open := func(label string) net.Conn {
		c, err := net.DialTimeout("tcp", listen, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil || string(b) != label {
			t.Fatalf("connected to %q: %v", b, err)
		}
		return c
	}
	old := open("A")
	rt.mu.RLock()
	if rt.ruleHits[0] != 1 {
		t.Error("IN-PORT rule did not match actual forwarding port")
	}
	rt.mu.RUnlock()
	next := forwardTestConfig(t, listen, second, "DIRECT", false)
	next.MixedPort = cfg.MixedPort
	if err := rt.reload(next); err != nil {
		t.Fatal(err)
	}
	now := open("B")
	for _, c := range []net.Conn{old, now} {
		io.WriteString(c, "still here")
		c.(*net.TCPConn).CloseWrite()
		reply, err := io.ReadAll(c)
		if err != nil || string(reply) != "still here" {
			t.Fatalf("half-close response %q: %v", reply, err)
		}
		c.Close()
	}
	other := forwardTestConfig(t, freeForwardAddress(t), second, "DIRECT", false)
	other.MixedPort = cfg.MixedPort
	if err := rt.reload(other); err == nil {
		t.Fatal("hot reload accepted listener migration without rebind")
	}
	got := open("B")
	got.Close()
}

func TestPortForwardStartupRollbackAndCycles(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	target := busy.Addr().String()
	cfg := forwardTestConfig(t, target, "127.0.0.1:80", "DIRECT", false)
	spare := freeForwardAddress(t)
	cfg.byListener[spare] = portForward{Listen: spare, Target: target}
	if err := runCore(context.Background(), cfg, t.TempDir(), nil); err == nil || !strings.Contains(err.Error(), "port forwarding listener") {
		t.Fatalf("startup failure %v", err)
	}
	for _, address := range []string{spare, fmt.Sprintf("127.0.0.1:%d", cfg.MixedPort)} {
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatalf("leaked %s: %v", address, err)
		}
		l.Close()
	}
	cfg.byListener[spare] = portForward{Listen: spare, Target: target, Policy: "DIRECT"}
	cfg.byListener[target] = portForward{Listen: target, Target: spare, Policy: "DIRECT"}
	if !cfg.forwardCycle(cfg.byListener[spare], target) {
		t.Fatal("missed direct forwarding cycle")
	}
}
