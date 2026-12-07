package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func nativeTestHelper(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("requires macOS WebKit and JavaScriptCore")
	}
	if os.Getenv("OPENSURGE_SCRIPT_RUNTIME") != "" {
		return
	}
	for _, path := range []string{"../.build/debug/ScriptRuntime", "../build/Open Surge.app/Contents/MacOS/ScriptRuntime", "../.build/release/ScriptRuntime"} {
		if info, err := os.Stat(path); err == nil && info.Mode()&0111 != 0 {
			full, err := filepath.Abs(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("OPENSURGE_SCRIPT_RUNTIME", full)
			return
		}
	}
	t.Skip("run swift build --product ScriptRuntime first")
}
func nativeConfig(t *testing.T, eng, kind, source string, debug bool) *CoreConfig {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture.js")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	return routingFixture(t, map[string]any{"profile-directory": dir, "rule-scripts": map[string]any{"Job": object{"engine": eng, "path": path, "type": kind, "timeout": 4, "debug": debug, "argument": "input"}}})
}

func TestNativeEnginesAndDebugSource(t *testing.T) {
	nativeTestHelper(t)
	for _, engine := range []string{"jsc", "webview"} {
		t.Run(engine, func(t *testing.T) {
			cfg := nativeConfig(t, engine, "generic", `setTimeout(()=>Promise.resolve().then(()=>$done({web:typeof WorkerGlobalScope!=="undefined",type:$script.type,arg:$argument,trigger:$trigger,base:btoa("abc")})),5)`, true)
			out, err := cfg.executeScript(context.Background(), "Job", object{"$trigger": "button"})
			if err != nil || out["web"] != (engine == "webview") || out["arg"] != "input" || out["base"] != "YWJj" || out["trigger"] != "button" {
				t.Fatal(out, err)
			}
			j := cfg.Scripts["Job"]
			if err = os.WriteFile(j.Path, []byte(`$done({value:"changed"})`), 0600); err != nil {
				t.Fatal(err)
			}
			out, err = cfg.executeScript(context.Background(), "Job", nil)
			if err != nil || out["value"] != "changed" {
				t.Fatal(out, err)
			}
			if _, err = j.compile(context.Background(), "bad", []byte("const ;")); err == nil {
				t.Fatal("accepted invalid native source")
			}
		})
	}
}
func TestWebKitOfflineWorker(t *testing.T) {
	nativeTestHelper(t)
	var received atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	source := `(async()=>{let blocked=false;try{await fetch("` + origin.URL + `")}catch{blocked=true};const bytes=await crypto.subtle.digest("SHA-256",new Uint8Array([65]));$done({digest:new Uint8Array(bytes)[0],blocked,decoded:new TextDecoder().decode(new Uint8Array([79,75])),worker:typeof WorkerGlobalScope!=="undefined"})})()`
	cfg := nativeConfig(t, "webview", "generic", source, false)
	out, err := cfg.executeScript(context.Background(), "Job", nil)
	if err != nil || out["blocked"] != true || out["worker"] != true || out["decoded"] != "OK" || out["digest"] != float64(85) || received.Load() != 0 {
		t.Fatal(out, err, received.Load())
	}
}
func TestNativeRuleDNSAndBinaryValues(t *testing.T) {
	nativeTestHelper(t)
	cfg := nativeConfig(t, "jsc", "rule", `$done({matched:$request.hostname==="a.test"})`, false)
	out, err := cfg.executeScript(context.Background(), "Job", object{"$request": object{"hostname": "a.test"}})
	if err != nil || out["matched"] != true {
		t.Fatal(out, err)
	}
	cfg = nativeConfig(t, "webview", "dns", `$done({addresses:[$domain==="a.test"?"127.0.0.1":"::1"]})`, false)
	out, err = cfg.executeScript(context.Background(), "Job", object{"$domain": "a.test"})
	if err != nil {
		t.Fatal(err)
	}
	addresses, _ := out["addresses"].([]any)
	if len(addresses) != 1 || addresses[0] != "127.0.0.1" {
		t.Fatal(out)
	}
	cfg = nativeConfig(t, "jsc", "generic", `$done({response:{body:new Uint8Array([$request.body[0],255])}})`, false)
	cfg.Scripts["Job"].BinaryBody = true
	out, err = cfg.executeScript(context.Background(), "Job", object{"$request": object{"body": string([]byte{128})}})
	if err != nil {
		t.Fatal(err)
	}
	if out["response"].(object)["body"] != string([]byte{128, 255}) {
		t.Fatal(out)
	}
}
func TestNativeTimeoutReloadAndShutdown(t *testing.T) {
	nativeTestHelper(t)
	for _, engine := range []string{"jsc", "webview"} {
		t.Run(engine, func(t *testing.T) {
			cfg := nativeConfig(t, engine, "generic", `while(true){}`, false)
			cfg.Scripts["Job"].Timeout = .25
			if _, err := cfg.executeScript(context.Background(), "Job", nil); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			cfg.Scripts["Job"].Timeout = 20
			r, err := newRuntime(cfg, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			start := func(c *CoreConfig) chan error {
				done := make(chan error, 1)
				go func() { _, err := c.executeScript(context.Background(), "Job", nil); done <- err }()
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					slots := jscSlots
					if engine == "webview" {
						slots = webkitSlots
					}
					if len(slots) > 0 {
						return done
					}
					time.Sleep(time.Millisecond)
				}
				t.Fatal("native job was not admitted")
				return nil
			}
			wait := func(ch chan error) {
				select {
				case err := <-ch:
					if err == nil || !strings.Contains(err.Error(), "cancel") {
						t.Fatal(err)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("native process survived cancellation")
				}
			}
			next := nativeConfig(t, engine, "generic", `while(true){}`, false)
			old := start(cfg)
			if err = r.reload(next); err != nil {
				t.Fatal(err)
			}
			wait(old)
			active := start(next)
			r.Close()
			wait(active)
		})
	}
}

func TestNativeConfiguredRulesDNSAndControllerPreview(t *testing.T) {
	nativeTestHelper(t)
	dir := t.TempDir()
	sources := map[string]string{
		"rule":  `$done({matched:$request.hostname==="blocked.test"})`,
		"dns":   `$done({address:$domain==="service.test"?"192.0.2.55":"192.0.2.99",ttl:10})`,
		"panel": `$done({title:new TextDecoder().decode(new Uint8Array([79,75])), panel:$input.panelName})`,
	}
	jobs := object{}
	for name, src := range sources {
		path := filepath.Join(dir, name+".js")
		if err := os.WriteFile(path, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
		eng, kind := "webview", name
		if name == "rule" {
			eng = "jsc"
		} else if name == "panel" {
			kind = "generic"
		}
		jobs[name] = object{"type": kind, "engine": eng, "path": path, "timeout": 5}
	}
	c := routingFixture(t, object{"hosts": object{"service.test": "script:dns"}, "rule-scripts": jobs, "rules": []string{"SCRIPT,rule,REJECT", "MATCH,DIRECT"}})
	c.Secret = "test-api-key"
	r, err := newRuntime(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	decision, err := c.Decide(ctx, RouteInput{Host: "blocked.test", Port: 80}, "rule", nil)
	if err != nil || decision.Leaf != "REJECT" {
		t.Fatal(decision, err)
	}
	addresses, err := c.lookup(ctx, "service.test")
	if err != nil || len(addresses) != 1 || addresses[0].String() != "192.0.2.55" {
		t.Fatal(addresses, err)
	}
	controller := r.ControllerHandler()
	call := func(path, body string) string {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("X-Key", c.Secret)
		w := httptest.NewRecorder()
		controller.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	panel := call("/scripts/run", `{"script_name":"panel","trigger":"button","panel":"Status"}`)
	if !strings.Contains(panel, `"title":"OK"`) || !strings.Contains(panel, `"panel":"Status"`) {
		t.Fatal(panel)
	}
	preview := call("/v1/scripting/evaluate", `{"script_text":"$done({engine:typeof WorkerGlobalScope,trigger:$trigger})","mock_type":"generic","engine":"webview","trigger":"editor"}`)
	if !strings.Contains(preview, `"engine":"function"`) || !strings.Contains(preview, `"trigger":"editor"`) {
		t.Fatal(preview)
	}
}

func TestNativeStoreTransactions(t *testing.T) {
	nativeTestHelper(t)
	for _, engine := range []string{"jsc", "webview"} {
		t.Run(engine, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			source := `const nilAtFirst=$persistentStore.read("saved")===null;
				const deleted=$persistentStore.write(null,"erase");
				const accepted=$persistentStore.write("stored","saved") && $persistentStore.write("per-script");
				$done({nilAtFirst,deleted,accepted,roundtrip:$persistentStore.read("saved"),own:$persistentStore.read()})`
			cfg := nativeConfig(t, engine, "generic", source, false)
			r, err := newRuntime(cfg, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			h := cfg.scriptHost.Load()
			path := cfg.Scripts["Job"].Path
			value := "seed"
			if !h.write(ctx, "key:erase", &value) {
				t.Fatal("seed")
			}
			out, err := cfg.executeScript(ctx, "Job", nil)
			if err != nil || out["nilAtFirst"] != true || out["accepted"] != true || out["deleted"] != true || out["roundtrip"] != "stored" || out["own"] != "per-script" {
				t.Fatal(out, err)
			}
			if h.read("key:saved") != "stored" || h.read(storageKey(path, nil)) != "per-script" || h.read("key:erase") != nil {
				t.Fatal("incorrect durable transaction")
			}
			// A real engine prepares this batch from a pinned runtime snapshot. Then
			// another caller changes a key read by the batch before it is committed.
			stage := func(script string) (*nativeStoreSnapshot, nativeStoreChanges) {
				t.Helper()
				snap, err := h.nativeSnapshot(path, dir)
				if err != nil {
					t.Fatal(err)
				}
				worker, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				reply, err := callNative(worker, object{"engine": engine, "source": script, "globals": object{}, "type": "generic", "store": snap.export()}, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				return snap, reply.Store
			}
			snapshot, batch := stage(`$persistentStore.read("saved"); $persistentStore.write("partial","published"); $done({})`)
			if !h.write(ctx, "key:saved", &value) {
				t.Fatal("concurrent write")
			}
			if err = h.commitNativeStore(ctx, snapshot, batch); err == nil || !strings.Contains(err.Error(), "conflict") {
				t.Fatal(err)
			}
			if h.read("key:published") != nil {
				t.Fatal("partially committed a conflicting batch")
			}
			snapshot, batch = stage(`$persistentStore.write("one","first");$persistentStore.write("two","second");$done({})`)
			h.write(ctx, "key:independent", &value)
			if err = h.commitNativeStore(ctx, snapshot, batch); err != nil {
				t.Fatal(err)
			}
			if h.read("key:independent") != value || h.read("key:first") != "one" || h.read("key:second") != "two" {
				t.Fatal("lost disjoint update")
			}
			snapshot, batch = stage(`$persistentStore.write("stale","late");$done({})`)
			next := routingFixture(t, nil)
			if err = r.reload(next); err != nil {
				t.Fatal(err)
			}
			if err = h.commitNativeStore(ctx, snapshot, batch); !errors.Is(err, context.Canceled) {
				t.Fatal("retired job wrote", err)
			}
			r.Close()
			reopened, err := newRuntime(routingFixture(t, nil), dir)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			current := reopened.config.scriptHost.Load()
			if current.read("key:late") != nil || current.read("key:saved") != value || current.read("key:second") != "two" {
				t.Fatal("unexpected saved values after reopening")
			}
		})
	}
}
