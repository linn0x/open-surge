package main

import (
	"context"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAutomaticOverrideAndAvoidedPolicy(t *testing.T) {
	cfg, finish := smartFixture(t)
	defer finish()
	cfg.Secret = "controller-test"
	rt := &Runtime{config: cfg}
	controller := rt.ControllerHandler()
	request := func(method, path, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Key", cfg.Secret)
		w := httptest.NewRecorder()
		controller.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	sg, g := cfg.smartGroups["Auto"], cfg.groupByName["Auto"]
	first, _ := cfg.smart.plan(sg, g.Proxies, "example.org")
	if first[0] != "A" {
		t.Fatal(first)
	}
	request("POST", "/v1/policies/avoided", `{"policy_name":"A","avoided":true}`, 200)
	request("POST", "/v1/policies/avoided", `{"policy_name":"unknown","avoided":true}`, 400)
	order, _ := cfg.smart.planWithAvoidance(sg, g.Proxies, "example.org", cfg.choices().avoided)
	if !slices.Equal(order, []string{"B", "A"}) {
		t.Fatal(order)
	}
	request("PUT", "/proxies/Auto", `{"name":"A"}`, 200)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	d, err := cfg.Decide(ctx, RouteInput{Host: "example.org", Port: 80}, "rule", nil)
	if err != nil || d.Leaf != "A" {
		t.Fatal(d, err)
	}
	if conn, err := cfg.dialDecision(ctx, "tcp", "example.org", &d, nil); err == nil {
		conn.Close()
		t.Fatal("pinned failing proxy fell back to another member")
	}
	prefs := cfg.choices()
	replacement := routingFixture(t, nil)
	clean := prefs.forConfig(replacement)
	if len(clean.pinned) != 0 || len(clean.avoided) != 0 {
		t.Fatal(clean)
	}
	if retained := prefs.forConfig(cfg); retained.pinned["Auto"] != "A" || !retained.avoided["A"] {
		t.Fatal(retained)
	}
	request("PUT", "/proxies/Auto", `{"name":""}`, 200)
	if got := cfg.pick("Auto", "example.org", nil); got != "B" {
		t.Fatal(got)
	}
	request("POST", "/v1/policies/avoided", `{"clear":true}`, 200)
	if body := request("GET", "/v1/policies/avoided", "", 200); !strings.Contains(body, `"policies":[]`) {
		t.Fatal(body)
	}
}

func TestFallbackAvoidanceOnlyWhenAlternativeIsUsable(t *testing.T) {
	cfg := routingFixture(t, map[string]any{"proxy-groups": []GroupConfig{
		{Name: "Auto", Type: "fallback", URL: "http://127.0.0.1/test", Proxies: []string{"DIRECT", "REJECT"}},
		{Name: "Manual", Type: "select", Proxies: []string{"DIRECT", "REJECT"}},
	}})
	p := cfg.choices().copy()
	p.avoided["DIRECT"] = true
	cfg.automatic.Store(p)
	if got := cfg.CurrentGroup("Manual", nil); got != "DIRECT" {
		t.Fatal(got)
	}
	if got := cfg.CurrentGroup("Auto", nil); got != "REJECT" {
		t.Fatal(got)
	}
	cfg.health["Auto"] = map[string]time.Duration{"DIRECT": time.Millisecond, "REJECT": -1}
	if got := cfg.CurrentGroup("Auto", nil); got != "DIRECT" {
		t.Fatal(got)
	}
}
