package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func requireSetMatch(t *testing.T, c *CoreConfig, host string, index int) {
	t.Helper()
	d, err := c.Decide(context.Background(), RouteInput{Host: host, Port: 80}, "rule", nil)
	if err != nil || d.RuleIndex != index {
		t.Fatalf("%s: %+v, %v", host, d, err)
	}
}

func TestLocalAndInlineRuleSets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ads.txt"), []byte("# domains\n.example.net\nexact.test\ninvalid entry!\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := routingFixture(t, map[string]any{
		"profile-directory": dir,
		"rule-sets": map[string][]string{
			"nested":   {"DOMAIN-SET,ads.txt", "DOMAIN,api.service", "NOT,((DEST-PORT,80))"},
			"compound": {"RULE-SET,nested", "DOMAIN-SUFFIX,private.test"},
		},
		"hosts": map[string]string{"mapped.test": "10.0.1.1"},
		"rules": []string{"RULE-SET,compound,REJECT", "RULE-SET,LAN,REJECT,no-resolve", "RULE-SET,SYSTEM,DIRECT", "MATCH,DIRECT"},
	})
	for _, tc := range []struct {
		host  string
		index int
	}{
		{"exact.test", 0}, {"a.example.net", 0}, {"example.net", 0}, {"a.exact.test", 3}, {"api.service", 0}, {"deep.private.test", 0},
		{"printer.local", 1}, {"192.168.1.5", 1}, {"mapped.test", 3}, {"captive.apple.com", 2},
	} {
		requireSetMatch(t, c, tc.host, tc.index)
	}
	sets := map[string][]string{"a": {"RULE-SET,b"}, "b": {"AND,((RULE-SET,a),(DOMAIN,x))"}}
	data, _ := json.Marshal(map[string]any{"mixed-port": 9999, "rule-sets": sets, "rules": []string{"RULE-SET,a,DIRECT", "MATCH,DIRECT"}})
	if _, err := parseConfig(data); err == nil {
		t.Fatal("accepted recursive reference")
	}
	data, _ = json.Marshal(map[string]any{"mixed-port": 9999, "profile-directory": dir, "rules": []string{"RULE-SET,ads.txt,DIRECT", "DOMAIN-SET,ads.txt,DIRECT", "MATCH,DIRECT"}})
	if _, err := parseConfig(data); err == nil {
		t.Fatal("accepted inconsistent file type")
	}
}

func TestRemoteRuleSetsCacheAndRefresh(t *testing.T) {
	var version atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { fmt.Fprintf(w, ".v%d.test\n", version.Load()) }))
	defer server.Close()
	dir := t.TempDir()
	settings := map[string]any{"profile-directory": dir, "rules": []string{"DOMAIN-SET," + server.URL + ",REJECT,update-interval=1", "MATCH,DIRECT"}}
	c := routingFixture(t, settings)
	requireSetMatch(t, c, "a.v0.test", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.RunHealthChecks(ctx, nil)
	version.Store(1)
	wait, finish := context.WithTimeout(ctx, 4*time.Second)
	defer finish()
	for {
		d, err := c.Decide(ctx, RouteInput{Host: "a.v1.test", Port: 80}, "rule", nil)
		if err != nil {
			t.Fatal(err)
		}
		if d.RuleIndex == 0 {
			break
		}
		select {
		case <-wait.Done():
			t.Fatal("resource did not refresh")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	server.Close()
	settings["rules"] = []string{"DOMAIN-SET," + server.URL + ",REJECT,update-interval=0", "MATCH,DIRECT"}
	offline := routingFixture(t, settings)
	requireSetMatch(t, offline, "a.v1.test", 0)
	requireSetMatch(t, offline, "a.v0.test", 1)
}

func TestInvalidRuleSetRefreshKeepsLastGoodRules(t *testing.T) {
	for _, tc := range []struct{ kind, valid, invalid string }{
		{"RULE-SET", "DOMAIN,old.test", "unrecognized rule document"},
		{"DOMAIN-SET", "old.test", "<!doctype html>\n<html>\n<body>\nMaintenance\n</body></html>"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			body := tc.valid
			var mu sync.RWMutex
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.RLock()
				defer mu.RUnlock()
				fmt.Fprintln(w, body)
			}))
			defer server.Close()
			cfg := routingFixture(t, map[string]any{"profile-directory": t.TempDir(), "rules": []string{tc.kind + "," + server.URL + ",REJECT", "MATCH,DIRECT"}})
			set := cfg.resources[server.URL]
			cached, err := os.ReadFile(set.cache)
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			body = tc.invalid
			mu.Unlock()
			if err := set.download(context.Background()); err == nil {
				t.Error("unusable rule document accepted as a successful refresh")
			}
			cfg.publishRules(set)
			requireSetMatch(t, cfg, "old.test", 0)
			current, err := os.ReadFile(set.cache)
			if err != nil || string(cached) != string(current) {
				t.Fatalf("cached rule set changed after an unusable update: %q, %v", current, err)
			}
			// A provider can deliberately clear a set with a valid, comment-only file.
			mu.Lock()
			body = "# no current entries"
			mu.Unlock()
			if err := set.download(context.Background()); err != nil {
				t.Fatal(err)
			}
			cfg.publishRules(set)
			requireSetMatch(t, cfg, "old.test", 1)
		})
	}
}

func TestDecisionPinsSetsAcrossBlockedDNSAndRefresh(t *testing.T) {
	c := routingFixture(t, map[string]any{
		"ipv6":      false,
		"rule-sets": map[string][]string{"list": {"DOMAIN,refresh.test"}},
		"rules":     []string{"AND,((RULE-SET,list),(IP-CIDR,198.51.100.0/24),(NOT,((RULE-SET,list)))),REJECT", "MATCH,DIRECT"},
	})
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	c.resolvers = []*net.Resolver{dnsExchangeResolver(func(ctx context.Context, q []byte) ([]byte, error) {
		once.Do(func() { close(entered) })
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		answer, _, err := responseForDNS(q, [4]byte{198, 51, 100, 9})
		return answer, err
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		d, err := c.Decide(ctx, RouteInput{Host: "refresh.test", Port: 80}, "rule", nil)
		if err == nil && d.Policy != "DIRECT" {
			err = fmt.Errorf("contradiction matched: %+v", d)
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first condition never reached DNS")
	}
	r := c.resources["inline:list"]
	r.current.Store(&setIndex{})
	c.publishRules(r)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	frozen := c.published.Load()
	c.retireRules()
	r.current.Store(&setIndex{exact: map[string]struct{}{"new.test": {}}})
	c.publishRules(r)
	if got := c.published.Load(); got != frozen {
		t.Fatal("late refresh overwrote a retired snapshot")
	}
}
