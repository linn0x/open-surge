package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeJob(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name+".js")
	if err := os.WriteFile(p, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func waitScript(t *testing.T, h *scriptSession, key, expected string) {
	t.Helper()
	limit := time.Now().Add(3 * time.Second)
	for time.Now().Before(limit) {
		if h.read("key:"+key) == expected {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s: got %v, want %s", key, h.read("key:"+key), expected)
}
func TestScriptJobsLifecycle(t *testing.T) {
	d := t.TempDir()
	path := writeJob(t, d, "event", `$persistentStore.write($event.name, $event.name); $done();`)
	cron := writeJob(t, d, "cron", `$persistentStore.write($cronexp,"cron");$done({})`)
	slow := writeJob(t, d, "slow", `$persistentStore.write("entered","slow");setTimeout(()=>{$persistentStore.write("late","slow");$done()},3000)`)
	config := func() *CoreConfig {
		return routingFixture(t, object{"rule-scripts": object{
			"start": object{"type": "event", "event-name": "engine-started", "path": path}, "reload": object{"type": "event", "event-name": "profile-reloaded", "path": path},
			"timer": object{"type": "cron", "cronexp": "* * * * * *", "path": cron}, "job": object{"type": "generic", "path": slow},
		}})
	}
	cfg := config()
	rt, err := newRuntime(cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	old := cfg.scriptHost.Load()
	waitScript(t, old, "engine-started", "engine-started")
	waitScript(t, old, "cron", "* * * * * *")
	done := make(chan error, 1)
	go func() { _, e := cfg.executeScript(context.Background(), "job", nil); done <- e }()
	waitScript(t, old, "slow", "entered")
	next := config()
	if err = rt.reload(next); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("retired job succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("retirement failed to cancel")
	}
	h := next.scriptHost.Load()
	waitScript(t, h, "profile-reloaded", "profile-reloaded")
	v := "bad"
	if old.write(context.Background(), "key:slow", &v) || old.choose(context.Background(), "GLOBAL", "REJECT") {
		t.Fatal("stale side effect")
	}
	waitScript(t, h, "slow", "entered")
	rt.Close()
	restarted, err := newRuntime(config(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	waitScript(t, restarted.config.scriptHost.Load(), "slow", "entered")
}
func TestScriptCallbacksAndDNS(t *testing.T) {
	d := t.TempDir()
	var calls atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); fmt.Fprint(w, "192.0.2.21") }))
	defer remote.Close()
	dns := writeJob(t, d, "resolver", `$httpClient.get($argument,(err,r,body)=>{if(err)throw new Error(err);$done({addresses:[body],ttl:60})})`)
	job := writeJob(t, d, "job", `clearTimeout(setTimeout(()=>{throw "late"},0));setTimeout(()=>{const ok=$persistentStore.write("ok");$done({title:atob(btoa($input.panelName)),saved:ok&&$persistentStore.read()==="ok",trigger:$trigger})},5)`)
	cfg := routingFixture(t, object{"hosts": object{"*.fixture.test": "script:dns"}, "rule-scripts": object{
		"dns": object{"type": "dns", "path": dns, "argument": remote.URL}, "generic": object{"type": "generic", "path": job},
	}})
	rt, e := newRuntime(cfg, d)
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	for range 2 {
		ips, e := cfg.lookup(context.Background(), "app.fixture.test")
		if e != nil || len(ips) != 1 || ips[0].String() != "192.0.2.21" {
			t.Fatalf("dns %v %v", ips, e)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("ttl missed: %d", calls.Load())
	}
	got, e := cfg.executeScript(context.Background(), "generic", object{"$trigger": "button", "$input": object{"panelName": "Panel"}})
	if e != nil || got["title"] != "Panel" || got["saved"] != true || got["trigger"] != "button" {
		t.Fatalf("generic: %v %v", got, e)
	}
}
func TestLocalHTTPJob(t *testing.T) {
	d := t.TempDir()
	request := writeJob(t, d, "request", `$done({body:$request.body+" request"})`)
	ignored := writeJob(t, d, "later", `$done({body:"wrong"})`)
	response := writeJob(t, d, "response", `$done({status:201,body:$response.body+" response"})`)
	cfg := routingFixture(t, object{"rule-scripts": object{
		"a": object{"type": "http-request", "pattern": ".*", "path": ignored, "order": 2, "requires-body": true},
		"b": object{"type": "http-request", "pattern": ".*", "path": request, "order": 1, "requires-body": true},
		"c": object{"type": "http-response", "pattern": ".*", "path": response, "order": 3, "requires-body": true}}})
	rt, e := newRuntime(cfg, d)
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	if rt.localScripts(u) != nil {
		t.Fatal("active without explicit local origin")
	}
	rt.mu.Lock()
	fmt.Sscan(u.Port(), &rt.localScriptPort)
	rt.mu.Unlock()
	if rt.localScripts(u) != cfg {
		t.Fatal("local origin did not activate")
	}
	other, _ := url.Parse("http://example.test:" + u.Port())
	if rt.localScripts(other) != nil {
		t.Fatal("unexpected remote hook")
	}
	trans := localHTTPTransport{rt.localScripts(u), http.DefaultTransport}
	r, _ := http.NewRequest("POST", origin.URL, strings.NewReader("sample"))
	res, e := trans.RoundTrip(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 201 || string(b) != "sample request response" {
		t.Fatalf("got %d %q", res.StatusCode, b)
	}
}
func TestScriptResourceCache(t *testing.T) {
	var body atomic.Value
	body.Store(`$done({version:1})`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body.Load().(string)) }))
	defer server.Close()
	d := t.TempDir()
	cfg := routingFixture(t, object{"profile-directory": d, "rule-scripts": object{"remote": object{"path": server.URL, "type": "generic", "script-update-interval": 1}}})
	rt, e := newRuntime(cfg, d)
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	run := func(c *CoreConfig) float64 {
		t.Helper()
		v, err := c.executeScript(context.Background(), "remote", nil)
		if err != nil {
			t.Fatal(err)
		}
		return v["version"].(float64)
	}
	if run(cfg) != 1 {
		t.Fatal("initial source")
	}
	body.Store(`$done({version:2})`)
	until := time.Now().Add(3 * time.Second)
	for run(cfg) != 2 {
		if time.Now().After(until) {
			t.Fatal("resource never refreshed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	rt.Close()
	server.Close()
	cached := routingFixture(t, object{"profile-directory": d, "rule-scripts": object{"remote": object{"path": server.URL, "type": "generic", "script-update-interval": -1}}})
	if run(cached) != 2 {
		t.Fatal("last-good program not restored")
	}
}

func TestBinaryHTTPJob(t *testing.T) {
	d := t.TempDir()
	p := writeJob(t, d, "binary", `const b=$response.body;if(!(b instanceof Uint8Array)||b[1]!==255)throw "bad bytes";$done({body:new Uint8Array([255,0,128])})`)
	cfg := routingFixture(t, object{"rule-scripts": object{"binary": object{"type": "http-response", "path": p, "pattern": ".*", "requires-body": true, "binary-body-mode": true}}})
	result, e := cfg.executeScript(context.Background(), "binary", object{"$response": object{"body": string([]byte{0, 255})}})
	if e != nil || result["body"] != string([]byte{255, 0, 128}) {
		t.Fatalf("%v %v", result, e)
	}
}

func TestScriptControlAndNotification(t *testing.T) {
	d := t.TempDir()
	control := writeJob(t, d, "control", `if(!$surge.setOutboundMode("global-proxy") || !Array.isArray($network.dns))throw "setup";$notification.post("Fixture","local","event",{identifier:"first"});$httpAPI("GET","/v1/outbound",null,r=>$done({mode:r.mode}))`)
	handler := writeJob(t, d, "notice", `$event.data["script-options"].identifier="updated";$persistentStore.write($event.data.body, "last-notice");$done()`)
	cfg := routingFixture(t, object{"rule-scripts": object{"control": object{"type": "generic", "path": control}, "onNotice": object{"type": "event", "path": handler, "event-name": "notification"}}})
	rt, err := newRuntime(cfg, d)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	result, e := cfg.executeScript(context.Background(), "control", nil)
	if e != nil || result["mode"] != "proxy" {
		t.Fatalf("control: %v %v", result, e)
	}
	waitScript(t, cfg.scriptHost.Load(), "last-notice", "event")
	notices := rt.connections()["scriptNotices"].([]object)
	if len(notices) != 1 || notices[0]["title"] != "Fixture" || notices[0]["script-options"].(object)["identifier"] != "first" {
		t.Fatal("incorrect notification publication")
	}
}

func TestScriptSelectGroupDetailsIsolated(t *testing.T) {
	dir := t.TempDir()
	job := writeJob(t, dir, "members", `const members = $surge.selectGroupDetails().groups.manual;
		members.reverse();
		$done({first: members[0]});`)
	var groups []GroupConfig
	var members []string
	for i := range 17 {
		name := fmt.Sprintf("member-%d", i)
		groups = append(groups, GroupConfig{Name: name, Type: "select", Proxies: []string{"DIRECT"}})
		members = append(members, name)
	}
	groups = append(groups, GroupConfig{Name: "manual", Type: "select", Proxies: members})
	cfg := routingFixture(t, object{"proxy-groups": groups, "rule-scripts": object{"members": object{"type": "generic", "path": job}}})
	rt, err := newRuntime(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	got, err := cfg.executeScript(context.Background(), "members", nil)
	if err != nil || got["first"] != "member-16" {
		t.Fatalf("script could not reorder its view: %v %v", got, err)
	}
	if first := cfg.CurrentGroup("manual", nil); first != "member-0" {
		t.Fatalf("script reordered the configured group: first is %q", first)
	}
	if name := cfg.CurrentGroup("manual", map[string]string{"manual": "member-16"}); name != "member-16" {
		t.Fatalf("indexed selection changed after the script: %q", name)
	}
}
