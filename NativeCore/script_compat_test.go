package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/andybalholm/brotli"
)

func TestScriptReadClientOptions(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/start" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "own", Path: "/"})
			http.Redirect(w, req, "/end", 302)
			return
		}
		w.Header().Add("X-Test", "a")
		w.Header().Add("X-Test", "b")
		w.Header().Set("Trailer", "X-Result")
		if c, e := req.Cookie("session"); e == nil {
			w.Header().Set("X-Cookie", c.Value)
		}
		w.Write([]byte{0, 255, 2})
		w.Header().Set("X-Result", "done")
	}))
	defer origin.Close()
	dir := t.TempDir()
	job := writeJob(t, dir, "reads", `
 const get=(opts)=>new Promise((resolve,reject)=>$httpClient.get(opts,(e,r,b)=> e?reject(e):resolve([r,b])));
 (async()=>{
   const [r0]=await get({url:$argument+"/end"});
   const [r1]=await get({url:$argument+"/start","auto-redirect":false});
   const [r2,b]=await get({url:$argument+"/end","full-header-mode":true,"binary-mode":true});
   const [r3]=await get({url:$argument+"/end","auto-cookie":false});
   $done({ok:!r0.headers["X-Cookie"] && r1.status===302 && r2.headers.some(h=>h.field==="X-Cookie"&&h.value==="own") &&
    r2.headers.filter(h=>h.field==="X-Test").length===2 && r2.trailers[0].value==="done" &&
    b instanceof Uint8Array && b.length===3 && b[1]===255 && !r3.headers["X-Cookie"]})
 })().catch(e=>$done({error:String(e)}));
 `)
	cfg := routingFixture(t, object{"rule-scripts": object{"read": object{"type": "generic", "path": job, "argument": origin.URL}}})
	rt, err := newRuntime(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	for range 2 {
		got, err := cfg.executeScript(context.Background(), "read", nil)
		if err != nil || got["ok"] != true {
			t.Fatalf("HTTP options: %v %v", got, err)
		}
	}
}

func TestCompressedScriptResponseAndReplay(t *testing.T) {
	plain := strings.Repeat("packet body", 100)
	for _, encoding := range []string{"gzip", "deflate", "br"} {
		t.Run(encoding, func(t *testing.T) {
			var buf bytes.Buffer
			var w io.WriteCloser
			switch encoding {
			case "gzip":
				w = gzip.NewWriter(&buf)
			case "deflate":
				w = zlib.NewWriter(&buf)
			default:
				w = brotli.NewWriter(&buf)
			}
			fmt.Fprint(w, plain)
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int64{1, 128, 2048} {
				res := &http.Response{Header: http.Header{"Content-Encoding": {encoding}}, Body: io.NopCloser(bytes.NewReader(buf.Bytes()))}
				got, ok, err := scriptResponseBody(res, limit)
				if err != nil || ok != (limit == 2048) || ok && got != plain {
					t.Fatalf("limit %d: ok=%v, err=%v", limit, ok, err)
				}
				wire, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if !bytes.Equal(wire, buf.Bytes()) {
					t.Fatal("encoded entity changed")
				}
			}
		})
	}
	req := httptest.NewRequest("GET", "http://localhost/", nil)
	if err := applyLocalRequest(req, object{"abort": true}, false); err == nil {
		t.Fatal("ignored request abort")
	}
	if _, err := applyLocalResponse(&http.Response{Body: http.NoBody}, object{"abort": true}, false); err == nil {
		t.Fatal("ignored response abort")
	}
}
func TestScriptUngzipAndRetest(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer origin.Close()
	dir := t.TempDir()
	job := writeJob(t, dir, "test", `if($utils.ungzip(new Uint8Array([0,1]))!==null || $utils.ungzip({})!==null) throw Error("bad gzip");
 $surge.retestGroup("test",r=>$done({ok:r.availablePolicyNames.join(",")==="DIRECT"}));`)
	cfg := routingFixture(t, object{"proxy-groups": []any{object{"name": "test", "type": "url-test", "url": origin.URL, "proxies": []string{"DIRECT", "REJECT"}}}, "rule-scripts": object{"test": object{"type": "generic", "path": job}}})
	rt, err := newRuntime(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	got, err := cfg.executeScript(context.Background(), "test", nil)
	if err != nil || got["ok"] != true {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestLocalScriptHTTPMethods(t *testing.T) {
	var escaped atomic.Bool
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { escaped.Store(true) }))
	defer outside.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, outside.URL, 307)
			return
		}
		data, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s|%s|%x", r.Method, r.Header.Get("Content-Type"), data)
	}))
	defer origin.Close()
	dir := t.TempDir()
	job := writeJob(t, dir, "http", `
 (async()=>{
  const run=(m,path,body)=>new Promise(resolve=>$httpClient[m]({url:$argument+path,body},(e,r,b)=>resolve(e?"ERR":b)));
  const ok=await run("post","/",{a:1})==="POST|application/json|7b2261223a317d" &&
   await run("put","/",new Uint8Array([255,0]))==="PUT||ff00" &&
   await run("patch","/","x")==="PATCH||78" && await run("delete","/")==="DELETE||" &&
   await run("options","/")==="OPTIONS||" && await run("post","/redirect","x")==="ERR";
  $done({ok})
 })().catch(e=>$done({error:String(e)}))`)
	cfg := routingFixture(t, object{"rule-scripts": object{"http": object{"type": "generic", "path": job, "argument": origin.URL}}})
	rt, err := newRuntime(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	got, err := cfg.executeScript(context.Background(), "http", nil)
	if err != nil || got["error"] == nil {
		t.Fatalf("write enabled without local origin: %v %v", got, err)
	}
	u, _ := url.Parse(origin.URL)
	rt.mu.Lock()
	fmt.Sscan(u.Port(), &rt.localScriptPort)
	rt.mu.Unlock()
	got, err = cfg.executeScript(context.Background(), "http", nil)
	if err != nil || got["ok"] != true || escaped.Load() {
		t.Fatalf("local request: %v %v", got, err)
	}
}

func TestCompressedLocalScriptPipeline(t *testing.T) {
	dir := t.TempDir()
	job := writeJob(t, dir, "edit", `
 if (!$response.trailers.some(h=>h.value==="verified") || $response.body!=="hello") throw Error("decoded response/trailers");
 if ($request.url.endsWith("headers")) $done({headers:{"X-Edited":"1"}});
 $done({body:$response.body+"!"});`)
	cfg := routingFixture(t, object{"rule-scripts": object{"edit": object{"type": "http-response", "path": job, "pattern": ".*", "requires-body": true, "full-header-mode": true}}})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Trailer", "X-Result")
		gz := gzip.NewWriter(w)
		io.WriteString(gz, "hello")
		gz.Close()
		w.Header().Set("X-Result", "verified")
	}))
	defer origin.Close()
	for _, path := range []string{"/headers", "/body"} {
		req := httptest.NewRequest("GET", origin.URL+path, nil)
		req.RequestURI = ""
		req.Header.Set("Accept-Encoding", "gzip")
		res, err := (localHTTPTransport{cfg, http.DefaultTransport}).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if path == "/headers" {
			if res.Header.Get("Content-Encoding") != "gzip" || res.Header.Get("X-Edited") != "1" {
				t.Fatal(res.Header)
			}
			gz, err := gzip.NewReader(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(gz)
			gz.Close()
			if err != nil || string(body) != "hello" {
				t.Fatalf("headers-only body: %q %v", body, err)
			}
		} else {
			body, err := io.ReadAll(res.Body)
			if err != nil || string(body) != "hello!" || res.Header.Get("Content-Encoding") != "" || res.ContentLength != 6 {
				t.Fatalf("edited body: %q %v %v", body, res.Header, err)
			}
		}
		res.Body.Close()
	}
}

func TestScriptNamedHTTPPolicy(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "yes") }))
	defer origin.Close()
	dir := t.TempDir()
	src := writeJob(t, dir, "named", `
 const get=p=>new Promise(resolve=>$httpClient.get({url:$argument,policy:p},(e,r,b)=>resolve(e?"blocked":b)));
 Promise.all([get("via"),get("REJECT"),get("missing")]).then(v=>$done({result:v.join("/")}));
 `)
	cfg := routingFixture(t, object{"proxy-groups": []any{object{"name": "via", "type": "select", "proxies": []string{"DIRECT", "REJECT"}}}, "rule-scripts": object{"named": object{"path": src, "type": "generic", "argument": origin.URL}}})
	rt, e := newRuntime(cfg, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	out, e := cfg.executeScript(context.Background(), "named", nil)
	if e != nil || out["result"] != "yes/blocked/blocked" || hits.Load() != 1 {
		t.Fatalf("%v %v hits=%d", out, e, hits.Load())
	}
}

func TestScriptHTTPSWriteOrigin(t *testing.T) {
	for _, raw := range []string{"http://example.test", "https://user@example.test", "https://example.test/api", "https://example.test/%2f", "https://example.test?q=1"} {
		if _, e := parseScriptWriteOrigin(raw); e == nil {
			t.Fatalf("accepted non-origin %q", raw)
		}
	}
	dir := t.TempDir()
	cfg := routingFixture(t, object{})
	rt, e := newRuntime(cfg, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	h := cfg.scriptHost.Load()
	origin, e := parseScriptWriteOrigin("https://EXAMPLE.test:443/")
	if e != nil {
		t.Fatal(e)
	}
	rt.mu.Lock()
	rt.scriptWriteOrigin = origin
	rt.mu.Unlock()
	for addr, want := range map[string]bool{"https://example.test/path": true, "https://example.test:443/": true, "https://sub.example.test": false, "https://example.test:8443": false, "https://example.test@other.test": false} {
		u, _ := url.Parse(addr)
		if got := h.acceptsScriptWriteURL(u); got != want {
			t.Fatalf("%s: %v", addr, got)
		}
	}
	next := routingFixture(t, object{})
	if err := rt.reload(next); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://example.test/path")
	if h.acceptsScriptWriteURL(u) || next.scriptHost.Load().acceptsScriptWriteURL(u) {
		t.Fatal("write origin survived replacement")
	}
}
