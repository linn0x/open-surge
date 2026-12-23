package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPerPolicyProbeThroughController(t *testing.T) {
	observed := make(chan string, 8)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", 400)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\n\r\n")
		rw.Flush()
		probe, err := http.ReadRequest(rw.Reader)
		if err != nil {
			return
		}
		observed <- probe.Method + " " + r.Host + probe.URL.Path
		if strings.HasPrefix(probe.URL.Path, "/slow") {
			time.Sleep(150 * time.Millisecond)
		}
		fmt.Fprint(conn, "HTTP/1.1 204 No Content\r\n\r\n")
	}))
	defer proxy.Close()
	addr := proxy.Listener.Addr().(*net.TCPAddr)
	c := routingFixture(t, map[string]any{
		"secret":         "probe-test",
		"proxy-test-url": "http://global.test/default",
		"proxies": []PolicyConfig{
			{Name: "node", Type: "http", Server: addr.IP.String(), Port: addr.Port, TestURL: "http://node.test/slow-node", TestTimeout: 0.05},
			{Name: "other", Type: "http", Server: addr.IP.String(), Port: addr.Port},
		},
		"proxy-groups": []GroupConfig{{Name: "manual", Type: "select", Proxies: []string{"node"}}, {Name: "group", Type: "url-test", URL: "http://group.test/default", Proxies: []string{"node"}}},
	})
	handler := (&Runtime{config: c}).ControllerHandler()
	for _, tc := range []struct {
		path, body, observed string
		status               int
	}{
		{"/proxies/node/delay", "", "HEAD node.test:80/slow-node", 502},
		{"/v1/policies/test", `{"policy_name":"node","timeout":2000}`, "HEAD node.test:80/slow-node", 200},
		{"/v1/policies/test", `{"policy_name":"node","url":"http://explicit.test/cli"}`, "HEAD explicit.test:80/cli", 200},
		{"/proxies/node/delay?url=http%3A%2F%2Fexplicit.test%2Fslow-gui&timeout=2000", "", "HEAD explicit.test:80/slow-gui", 200},
		{"/proxies/other/delay", "", "HEAD global.test:80/default", 200},
		{"/v1/policy_groups/test", `{"group_name":"group","timeout":2000}`, "HEAD node.test:80/slow-node", 200},
		{"/v1/policy_groups/test", `{"group_name":"group","url":"http://explicit.test/group","timeout":2000}`, "HEAD explicit.test:80/group", 200},
		{"/v1/policy_groups/test", `{"group_name":"manual","url":"http://explicit.test/group","timeout":2000}`, "HEAD explicit.test:80/group", 200},
	} {
		method := http.MethodGet
		if tc.body != "" {
			method = http.MethodPost
		}
		req := httptest.NewRequest(method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer probe-test")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Fatalf("%s %s: got %d: %s", tc.path, tc.body, w.Code, w.Body.String())
		}
		if tc.path == "/v1/policy_groups/test" && !strings.Contains(w.Body.String(), `"available":["node"]`) {
			t.Fatalf("group probe failed: %s", w.Body.String())
		}
		select {
		case got := <-observed:
			if got != tc.observed {
				t.Fatalf("%s: got %s, want %s", tc.path, got, tc.observed)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not reach the proxy", tc.path)
		}
	}
}

func TestProxyConnectTimeoutEndsWhenCarrierConnects(t *testing.T) {
	c := routingFixture(t, map[string]any{"proxies": []PolicyConfig{{Name: "node", Type: "http", Server: "proxy.test", Port: 1080, TestTimeout: 0.05}}})
	parent, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stalled := splitCarrier(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "proxy.test:1080" || carrierDialTimeout(ctx) != 50*time.Millisecond {
			t.Errorf("unexpected dial %s %s %v", network, addr, carrierDialTimeout(ctx))
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	_, err := c.Dial(context.WithValue(parent, splitCarrierKey{}, stalled), "tcp", "final.test:80", "node")
	if !errors.Is(err, context.DeadlineExceeded) || parent.Err() != nil {
		t.Fatalf("stalled TCP carrier: %v (parent: %v)", err, parent.Err())
	}
	client, server := net.Pipe()
	defer server.Close()
	ready := splitCarrier(func(ctx context.Context, network, addr string) (net.Conn, error) { return client, nil })
	go func() {
		r, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil || r.Method != http.MethodConnect || r.Host != "final.test:80" {
			return
		}
		// The TCP carrier already connected. The origin tunnel may take longer.
		time.Sleep(100 * time.Millisecond)
		fmt.Fprint(server, "HTTP/1.1 200 OK\r\n\r\nlive")
	}()
	conn, err := c.Dial(context.WithValue(parent, splitCarrierKey{}, ready), "tcp", "final.test:80", "node")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "live" {
		t.Fatalf("tunnel data %q: %v", buf, err)
	}
}
