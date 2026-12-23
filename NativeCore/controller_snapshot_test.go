package main

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestHistoryCursorWithRollover(t *testing.T) {
	cfg := routingFixture(t, map[string]any{"secret": "fixture"})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	handler := rt.ControllerHandler()
	get := func(path string) map[string]any {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer fixture")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		var got map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		return got
	}
	full := get("/history?cursor=")
	initial := full["cursor"].(string)
	if len(full["connections"].([]any)) != 0 || get("/history?cursor=" + initial)["unchanged"] != true {
		t.Fatal("invalid empty history")
	}
	for i := 0; i < 510; i++ {
		rt.mu.Lock()
		rt.archive(flowRecord{id: strconv.Itoa(i), ended: time.Unix(int64(i), 0), status: "Completed"})
		rt.mu.Unlock()
	}
	page := get("/history?cursor=" + initial)
	rows := page["connections"].([]any)
	if len(rows) != 500 || rows[0].(map[string]any)["id"] != "509" || rows[len(rows)-1].(map[string]any)["id"] != "10" {
		t.Fatal("incorrect history order after wrap")
	}
	same := get("/history?cursor=" + page["cursor"].(string))
	if same["unchanged"] != true || same["connections"] != nil {
		t.Fatal("unchanged snapshot included a payload")
	}
	if legacy := get("/history"); len(legacy["connections"].([]any)) != 500 || len(legacy) != 1 {
		t.Fatal("legacy history response changed")
	}
}

func TestAdmittedSelectionSurvivesReload(t *testing.T) {
	cfg := routingFixture(t, map[string]any{"proxy-groups": []GroupConfig{{Name: "G", Type: "select", Proxies: []string{"DIRECT", "REJECT"}}}})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err := rt.choose("G", "REJECT"); err != nil {
		t.Fatal(err)
	}
	saved := rt.currentSelections()
	if err := rt.reload(routingFixture(t, nil)); err != nil {
		t.Fatal(err)
	}
	if saved["G"] != "REJECT" || rt.currentSelections()["G"] != "" {
		t.Fatal("reloading changed an already admitted selection")
	}
}

// Measure the controller work needed for the traffic part of CLI/MCP status.
func BenchmarkStatusCounters(b *testing.B) {
	cfg, err := parseConfig([]byte(`{"mixed-port":16152,"secret":"fixture","rules":["MATCH,DIRECT"]}`))
	if err != nil {
		b.Fatal(err)
	}
	rt, err := newRuntime(cfg, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer rt.Close()
	rt.mu.Lock()
	for i := 0; i < 1500; i++ {
		id := strconv.Itoa(i)
		rt.active[id] = &flow{id: id, started: time.Unix(int64(i), 0), metadata: flowMetadata{host: "node-" + id + ".example"}}
	}
	rt.mu.Unlock()
	defer func() { rt.mu.Lock(); clear(rt.active); rt.mu.Unlock() }()
	handler := rt.ControllerHandler()
	for _, path := range []string{"/connections", "/v1/traffic"} {
		b.Run(path, func(b *testing.B) {
			req := httptest.NewRequest("GET", path, nil)
			req.Header.Set("Authorization", "Bearer fixture")
			b.ReportAllocs()
			b.ResetTimer()
			var size int
			for i := 0; i < b.N; i++ {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				if w.Code != 200 {
					b.Fatal(w.Code)
				}
				size = w.Body.Len()
			}
			b.ReportMetric(float64(size), "bytes/response")
		})
	}
}
