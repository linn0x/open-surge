package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

func smartFixture(t *testing.T) (*CoreConfig, func()) {
	t.Helper()
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unavailable", 502) }))
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err == nil {
			_, _ = io.WriteString(conn, line)
		}
	}))
	policy := func(name string, s *httptest.Server) PolicyConfig {
		host, pt, _ := net.SplitHostPort(s.Listener.Addr().String())
		p, _ := strconv.Atoi(pt)
		return PolicyConfig{Name: name, Type: "http", Server: host, Port: p}
	}
	c := routingFixture(t, map[string]any{"proxies": []PolicyConfig{policy("A", dead), policy("B", live)}, "proxy-groups": []GroupConfig{
		{Name: "Auto", Type: "smart", Proxies: []string{"A", "B"}, Priority: "A:0.1"},
	}, "rules": []string{"MATCH,Auto"}})
	return c, func() { dead.Close(); live.Close() }
}
func TestSmartFailoverSiteFeedbackPersistence(t *testing.T) {
	c, closeFixtures := smartFixture(t)
	defer closeFixtures()
	home := t.TempDir()
	store, err := openSmart(home)
	if err != nil {
		t.Fatal(err)
	}
	c.smart = store
	sg := c.smartGroups["Auto"]
	g := c.groupByName["Auto"]
	old, first := store.plan(sg, g.Proxies, "app.example.com")
	if old[0] != "A" {
		t.Fatal(old)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d, err := c.Decide(ctx, RouteInput{Host: "app.example.com", Port: 80}, "rule", nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := c.dialDecision(ctx, "tcp", "app.example.com", &d, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	defer conn.Close()
	if _, err = io.WriteString(conn, "hello\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || resp != "hello\n" || d.Leaf != "B" {
		t.Fatal(resp, d, err)
	}
	// A later URL probe can recover A globally, while this site keeps its failure record.
	store.sample(sg, "", "A", 0, time.Millisecond, false)
	store.sample(sg, "app.example.com", "A", first, time.Millisecond, false)
	next, rev := store.plan(sg, g.Proxies, "cdn.example.com")
	if next[0] != "B" || rev == first {
		t.Fatal(next, rev, first)
	}
	unrelated, _ := store.plan(sg, g.Proxies, "store.example.org")
	if unrelated[0] != "A" {
		t.Fatal("different site did not use recovered A", unrelated)
	}
	if err = store.flush(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openSmart(home)
	if err != nil {
		t.Fatal(err)
	}
	next, _ = reopened.plan(sg, g.Proxies, "www.example.com")
	if next[0] != "B" {
		t.Fatal("lost site history", next)
	}
	if order, _ := reopened.plan(sg, g.Proxies, ""); order[0] != "B" {
		t.Fatal("lost usage", order)
	}
}
func TestSmartConcurrentNewSiteAndStaleCallbacks(t *testing.T) {
	c, closeFixtures := smartFixture(t)
	defer closeFixtures()
	group, g := c.smartGroups["Auto"], c.groupByName["Auto"]
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			members, _ := c.smart.plan(group, g.Proxies, "example.test")
			if members[0] != "A" {
				t.Errorf("conflicting first choice %v", members)
			}
		}()
	}
	wg.Wait()
	_, revision := c.smart.plan(group, g.Proxies, "example.test")
	c.smart.sample(group, "example.test", "A", revision, 0, true)
	updated, ok := c.smart.retry(group, "example.test", "B", revision)
	if !ok || revision == updated {
		t.Fatal(updated, ok)
	}
	c.smart.sample(group, "example.test", "A", revision, time.Millisecond, false)
	next, _ := c.smart.plan(group, g.Proxies, "example.test")
	if next[0] != "B" {
		t.Fatal(next)
	}
}
