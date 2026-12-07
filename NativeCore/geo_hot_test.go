package main

import (
	"bytes"
	"context"
	"encoding/json"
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

func countryRequest(handler http.Handler, method, endpoint string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, endpoint, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer fixture")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response
}

func countryUpdateBody(t *testing.T, path string, revision uint64) []byte {
	t.Helper()
	body, err := json.Marshal(object{"path": path, "revision": revision})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestHotCountryUpdateKeepsDecisionsAndRuntimeState(t *testing.T) {
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	observed, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	go func() {
		signal := sync.OnceFunc(func() { close(observed) })
		buf := make([]byte, 1500)
		for {
			n, peer, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			signal()
			<-resume
			answer, _, err := responseForDNS(buf[:n], [4]byte{198, 51, 100, 42})
			if err == nil {
				_, _ = dns.WriteTo(answer, peer)
			}
		}
	}()
	dir, err := filepath.Abs("testdata/geoip")
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "Country.mmdb")
	cfg := routingFixture(t, object{"secret": "fixture", "geoip-country-database": source,
		"geoip-asn-database": filepath.Join(dir, "ASN.mmdb"), "ipv6": false,
		"dns":   object{"enable": true, "nameserver": []string{dns.LocalAddr().String()}},
		"rules": []string{"AND,((GEOIP,JP),(IP-ASN,64513)),REJECT", "MATCH,DIRECT"}})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	handler := rt.ControllerHandler()
	rt.mu.Lock()
	rt.localScriptPort, rt.scriptWriteOrigin, rt.mode = 3456, "test-origin", "global"
	rt.mu.Unlock()
	counter := rt.counter.Load()
	atomic.StoreUint64(&counter.hits[0], 17)
	script := cfg.scriptHost.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	result := make(chan Decision, 1)
	go func() {
		d, _ := cfg.Decide(ctx, RouteInput{Host: "wait.test", Port: 80}, "rule", nil)
		result <- d
	}()
	select {
	case <-observed:
	case <-ctx.Done():
		t.Fatal("decision did not reach DNS")
	}
	original, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "replacement.mmdb")
	if err := os.WriteFile(path, bytes.Replace(original, []byte("JP"), []byte("GB"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	body := countryUpdateBody(t, path, 1)
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- countryRequest(handler, "PUT", "/geoip/country", body).Code }()
	}
	a, b := <-codes, <-codes
	if !(a == 200 && b == 409 || a == 409 && b == 200) {
		t.Fatalf("concurrent writers got %d, %d", a, b)
	}
	unblock()
	if d := <-result; d.RuleIndex != 0 || d.Policy != "REJECT" {
		t.Fatalf("in-flight decision lost its reader: %+v", d)
	}
	requireSetMatch(t, cfg, "wait.test", 1)
	inspect := func(wantRevision uint64, wantPath string) {
		t.Helper()
		response := countryRequest(handler, "GET", "/configs", nil)
		var status struct {
			Revision uint64
			Path     string `json:"geoip-country-database"`
		}
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &status) != nil || status.Revision != wantRevision || status.Path != wantPath {
			t.Fatalf("configuration state: %s", response.Body.String())
		}
	}
	inspect(2, path)
	if rt.counter.Load() != counter || atomic.LoadUint64(&counter.hits[0]) != 17 || cfg.scriptHost.Load() != script ||
		rt.localScriptPort != 3456 || rt.scriptWriteOrigin != "test-origin" || rt.mode != "global" {
		t.Fatal("country-only update reset the routing or script session")
	}
	if w := countryRequest(handler, "PUT", "/geoip/country", countryUpdateBody(t, filepath.Join(dir, "ASN.mmdb"), 2)); w.Code != 400 {
		t.Fatalf("accepted a non-country database: %d", w.Code)
	}
	inspect(2, path)
	if err := rt.reload(routingFixture(t, object{"secret": "fixture"})); err != nil {
		t.Fatal(err)
	}
	if w := countryRequest(handler, "PUT", "/geoip/country", countryUpdateBody(t, path, 2)); w.Code != 409 {
		t.Fatalf("old profile updated the new profile: %d", w.Code)
	}
	inspect(3, "")
}
