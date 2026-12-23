package main

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestExplainRoute(t *testing.T) {
	cfg := routingFixture(t, object{"rules": []string{"DOMAIN-SUFFIX,chatgpt.com,DIRECT", "DOMAIN,xn--bcher-kva.test,REJECT", "IP-CIDR,1.1.1.0/24,REJECT", "MATCH,DIRECT"}})
	cfg.Secret = "test-control"
	rt, err := newRuntime(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	ctx := context.Background()
	for name, index := range map[string]int{"ChatGPT.COM.": 0, "a.chatgpt.com": 0, "Bücher.test": 1, "1.1.1.1": 2, "8.8.8.8": 3} {
		o, err := rt.explain(ctx, routeQuery{Host: name})
		if err != nil || o["index"] != index {
			t.Fatal(name, o, err)
		}
	}
	if o, err := rt.explain(ctx, routeQuery{Host: "nochatgpt.com"}); err != nil || o["incomplete"] == nil {
		t.Fatal(o, err)
	}
	rt.virtualDNS.acquireLease()
	alias, ok := rt.virtualDNS.assign(virtualDestination{"chatgpt.com", netip.MustParseAddr("1.1.1.1")}, time.Now())
	if !ok {
		t.Fatal("alias allocation")
	}
	o, err := rt.explain(ctx, routeQuery{Host: alias.String(), Network: "udp", Hostname: "other.test"})
	if err != nil || o["source"] != "virtual-dns" || o["index"] != 0 || o["destination"] != "1.1.1.1" {
		t.Fatal(o, err)
	}
	if _, err := rt.restoreDestination(&RouteInput{Host: alias.String()}, false); err == nil {
		t.Fatal("unauthenticated alias")
	}
	rt.archive(flowRecord{started: time.Now(), status: "Completed", metadata: flowMetadata{host: "chatgpt.com", network: "udp", destinationPort: "443", hostSource: "virtual-dns"}, chain: []string{"DIRECT"}})
	if o, _ := rt.explain(ctx, routeQuery{Host: "chatgpt.com", Network: "udp"}); o["observed"] == nil {
		t.Fatal(o)
	}
	if o, _ := rt.explain(ctx, routeQuery{Host: "chatgpt.com", Network: "tcp"}); o["observed"] != nil {
		t.Fatal(o)
	}
	for _, auth := range []bool{false, true} {
		req := httptest.NewRequest("POST", "/v1/rules/explain", strings.NewReader(`{"host":"chatgpt.com"}`))
		if auth {
			req.Header.Set("Authorization", "Bearer "+cfg.Secret)
		}
		w := httptest.NewRecorder()
		rt.ControllerHandler().ServeHTTP(w, req)
		if (auth && w.Code != 200) || (!auth && w.Code != 401) {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func TestSmartPreviewAndRecovery(t *testing.T) {
	c, done := smartFixture(t)
	defer done()
	g := c.smartGroups["Auto"]
	rt := &Runtime{config: c, mode: "rule"}
	dirty := c.smart.dirty
	o, err := rt.explain(context.Background(), routeQuery{Host: "example.test"})
	if err != nil || o["leaf"] != "A" || c.smart.dirty != dirty {
		t.Fatal(o, err)
	}
	for _, seconds := range []int{30, 60, 120, 240, 300, 300} {
		c.smart.sample(g, "", "A", 0, 0, true)
		m := c.smart.data[g.key].Policies["A"]
		if m.FailedUntil.Sub(m.Last) != time.Duration(seconds)*time.Second {
			t.Fatal(m)
		}
	}
	if o, _ := rt.explain(context.Background(), routeQuery{Host: "example.test"}); o["leaf"] != "B" {
		t.Fatal(o)
	}
	c.smart.sample(g, "", "A", 0, time.Millisecond, false)
	if o, _ := rt.explain(context.Background(), routeQuery{Host: "example.test"}); o["leaf"] != "A" {
		t.Fatal(o)
	}
}
