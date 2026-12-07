package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

func mockInput(kind string) object {
	request := object{"url": "http://example.test/", "method": "GET", "headers": map[string]string{}, "id": "preview"}
	switch kind {
	case "http-request", "rule":
		return object{"$request": request}
	case "http-response":
		return object{"$request": request, "$response": object{"status": 200, "headers": map[string]string{}, "body": ""}}
	case "dns":
		return object{"$domain": "example.test"}
	case "cron":
		return object{"$cronexp": "0 0 * * *"}
	case "generic":
		return object{}
	case "event":
		return object{"$event": object{"name": "manually", "data": object{}}}
	}
	return nil
}
func (r *Runtime) previewEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("PUT /scripts/write-origin", func(w http.ResponseWriter, req *http.Request) {
		var data struct{ Origin string }
		if err := readBody(w, req, &data); err != nil {
			bad(w, err)
			return
		}
		origin, err := parseScriptWriteOrigin(strings.TrimSpace(data.Origin))
		if err != nil {
			bad(w, err)
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.closed {
			reply(w, 503, object{"message": "engine is stopping"})
			return
		}
		r.scriptWriteOrigin = origin
		reply(w, 200, object{"origin": origin})
	})
	mux.HandleFunc("POST /v1/scripting/evaluate", func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Text    string `json:"script_text"`
			Type    string `json:"mock_type"`
			Timeout float64
			Engine  string
			Trigger string
		}
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		if b.Type == "" {
			b.Type = "cron"
		}
		if b.Timeout == 0 {
			b.Timeout = 5
		}
		input := mockInput(b.Type)
		if input == nil || b.Text == "" || len(b.Text) > 2<<20 || b.Timeout <= 0 || b.Timeout > 60 {
			bad(w, errors.New("invalid script text, mock type or timeout"))
			return
		}
		input["$trigger"] = "http-api"
		if b.Trigger == "editor" {
			input["$trigger"] = "editor"
		} else if b.Trigger != "" {
			bad(w, errors.New("unknown preview trigger"))
			return
		}
		j := &RuleScript{Type: b.Type, Timeout: b.Timeout, Engine: b.Engine}
		if b.Engine != "" && b.Engine != "auto" && !j.native() {
			bad(w, errors.New("unknown script engine"))
			return
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			reply(w, 503, object{"message": "engine is stopping"})
			return
		}
		session := r.config.scriptHost.Load()
		r.scriptTasks.Add(1)
		r.mu.Unlock()
		defer r.scriptTasks.Done()
		ctx, cancel := context.WithCancel(req.Context())
		defer cancel()
		if session != nil {
			detach := context.AfterFunc(session.ctx, cancel)
			defer detach()
		}
		program, err := j.compile(ctx, "Preview", []byte(b.Text))
		if err != nil {
			bad(w, err)
			return
		}
		j.program = program
		cfg := CoreConfig{Scripts: map[string]*RuleScript{"Preview": j}}
		result, err := cfg.executeScript(ctx, "Preview", input)
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{"result": result})
	})
	mux.HandleFunc("PUT /scripts/local-port", func(w http.ResponseWriter, req *http.Request) {
		var b struct{ Port int }
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if b.Port < 0 || b.Port > 65535 || b.Port == r.config.MixedPort || strings.HasSuffix(r.config.ExternalController, ":"+strconv.Itoa(b.Port)) || r.closed {
			bad(w, errors.New("choose the port of your local development server"))
			return
		}
		r.localScriptPort = b.Port
		reply(w, 200, object{"port": b.Port})
	})
	mux.HandleFunc("GET /scripts/local-port", func(w http.ResponseWriter, req *http.Request) {
		r.mu.RLock()
		p, origin := r.localScriptPort, r.scriptWriteOrigin
		r.mu.RUnlock()
		reply(w, 200, object{"port": p, "origin": origin})
	})
}
func (r *Runtime) localScripts(u *url.URL) *CoreConfig {
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.IsLoopback() || u.Scheme != "http" {
		return nil
	}
	port := 80
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port())
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || port == 0 || port != r.localScriptPort {
		return nil
	}
	return r.config
}
func (c *CoreConfig) httpJob(kind, target string) string {
	winner := ""
	for name, j := range c.Scripts {
		if j.Type == kind && j.pattern.MatchString(target) && (winner == "" || j.Order < c.Scripts[winner].Order || j.Order == c.Scripts[winner].Order && name < winner) {
			winner = name
		}
	}
	return winner
}
func scriptHeaders(h http.Header, full bool) any {
	if !full {
		fields := map[string]string{}
		for k, v := range h {
			fields[k] = strings.Join(v, ", ")
		}
		return fields
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := []object{}
	for _, k := range keys {
		for _, v := range h[k] {
			pairs = append(pairs, object{"field": k, "value": v})
		}
	}
	return pairs
}
func resultHeaders(fields any) (http.Header, error) {
	result := http.Header{}
	add := func(k string, raw any) error {
		v, ok := raw.(string)
		if !ok || k == "" || strings.ContainsAny(k, " \t:\r\n") || strings.ContainsAny(v, "\r\n") {
			return errors.New("invalid script header")
		}
		result.Add(k, v)
		return nil
	}
	switch v := fields.(type) {
	case object:
		for k, value := range v {
			if err := add(k, value); err != nil {
				return nil, err
			}
		}
	case []any:
		for _, pair := range v {
			row, _ := pair.(object)
			key, _ := row["field"].(string)
			if err := add(key, row["value"]); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("invalid header object")
	}
	return result, nil
}

type previewBody struct {
	io.Reader
	io.Closer
}

func readScriptBody(body io.ReadCloser, max int64) (string, io.ReadCloser, bool, error) {
	if body == nil {
		return "", nil, true, nil
	}
	data, err := io.ReadAll(io.LimitReader(body, max+1))
	if err != nil {
		body.Close()
		return "", nil, false, err
	}
	if int64(len(data)) > max {
		return "", previewBody{io.MultiReader(bytes.NewReader(data), body), body}, false, nil
	}
	body.Close()
	return string(data), io.NopCloser(bytes.NewReader(data)), true, nil
}
func scriptBodyLimit(j *RuleScript) int64 {
	if j.MaxSize == 0 {
		return 10 << 20
	}
	if j.MaxSize < 0 {
		return 32 << 20
	}
	return min(j.MaxSize, 32<<20)
}

type localHTTPTransport struct {
	cfg  *CoreConfig
	base http.RoundTripper
}

func (t localHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target := req.URL.String()
	requestName := t.cfg.httpJob("http-request", target)
	responseName := t.cfg.httpJob("http-response", target)
	if requestName == "" && responseName == "" {
		return t.base.RoundTrip(req)
	}
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	id := hex.EncodeToString(nonce[:])
	requestInfo := func(full bool) object {
		return object{"url": req.URL.String(), "method": req.Method, "id": id, "headers": scriptHeaders(req.Header, full)}
	}
	if requestName != "" {
		job := t.cfg.Scripts[requestName]
		input := requestInfo(job.FullHeaders)
		if job.RequiresBody && req.Body != nil {
			v, body, ok, err := readScriptBody(req.Body, scriptBodyLimit(job))
			req.Body = body
			if err != nil {
				return nil, err
			}
			if !ok {
				body.Close()
				return nil, errors.New("request exceeds script body limit")
			}
			if v != "" {
				input["body"] = v
			}
		}
		result, err := t.cfg.executeScript(req.Context(), requestName, object{"$request": input})
		if err != nil {
			if req.Body != nil {
				req.Body.Close()
			}
			return nil, err
		}
		if err = applyLocalRequest(req, result, job.RequiresBody); err != nil {
			if req.Body != nil {
				req.Body.Close()
			}
			return nil, err
		}
		if out, ok := result["response"].(object); ok {
			if req.Body != nil {
				req.Body.Close()
			}
			res := &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody, Request: req}
			return applyLocalResponse(res, out, true)
		}
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || responseName == "" {
		return resp, err
	}
	job := t.cfg.Scripts[responseName]
	input := object{"status": resp.StatusCode, "headers": scriptHeaders(resp.Header, job.FullHeaders)}
	if job.RequiresBody && resp.Body != nil {
		v, ok, e := scriptResponseBody(resp, scriptBodyLimit(job))
		if e != nil {
			if resp.Body != nil {
				resp.Body.Close()
			}
			return nil, e
		}
		if !ok {
			return resp, nil
		}
		if v != "" {
			input["body"] = v
		}
		if len(resp.Trailer) > 0 {
			input["trailers"] = scriptHeaders(resp.Trailer, job.FullHeaders)
		}
	}
	result, err := t.cfg.executeScript(req.Context(), responseName, object{"$request": requestInfo(job.FullHeaders), "$response": input})
	if err != nil {
		resp.Body.Close()
		return nil, err
	}
	return applyLocalResponse(resp, result, job.RequiresBody)
}
func applyLocalRequest(req *http.Request, r object, canBody bool) error {
	if aborted, _ := r["abort"].(bool); aborted {
		return errors.New("request aborted by local HTTP script")
	}
	if raw, ok := r["url"]; ok {
		v, _ := raw.(string)
		u, e := url.Parse(v)
		if e != nil || u.Host != req.URL.Host || u.Scheme != req.URL.Scheme || u.User != nil {
			return errors.New("preview URL must stay on the selected local origin")
		}
		req.URL = u
	}
	if v, ok := r["headers"]; ok {
		h, e := resultHeaders(v)
		if e != nil {
			return e
		}
		req.Header = h
	}
	if v, ok := r["body"]; ok {
		body, ok := v.(string)
		if !ok || !canBody {
			return errors.New("unexpected request body")
		}
		if req.Body != nil {
			req.Body.Close()
		}
		req.Body = io.NopCloser(strings.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Del("Content-Length")
		req.TransferEncoding = nil
	}
	return nil
}
func applyLocalResponse(res *http.Response, r object, canBody bool) (*http.Response, error) {
	fail := func(reason string) (*http.Response, error) {
		if res.Body != nil {
			res.Body.Close()
		}
		return nil, errors.New(reason)
	}
	if aborted, _ := r["abort"].(bool); aborted {
		return fail("response aborted by local HTTP script")
	}
	if v, ok := r["status"]; ok {
		n, ok := v.(float64)
		if !ok || n < 200 || n > 599 || float64(int(n)) != n {
			return fail("invalid response status")
		}
		res.StatusCode = int(n)
		res.Status = fmt.Sprintf("%d %s", int(n), http.StatusText(int(n)))
	}
	if v, ok := r["headers"]; ok {
		h, e := resultHeaders(v)
		if e != nil {
			return fail(e.Error())
		}
		// The body retains its wire encoding until the script supplies a replacement.
		// A header-only result cannot relabel the bytes as a different entity.
		if _, replaced := r["body"]; !replaced {
			if encoding := res.Header.Get("Content-Encoding"); encoding != "" {
				h.Set("Content-Encoding", encoding)
			} else {
				h.Del("Content-Encoding")
			}
			if res.ContentLength >= 0 {
				h.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
			} else {
				h.Del("Content-Length")
			}
		}
		res.Header = h
	}
	if v, ok := r["body"]; ok {
		body, ok := v.(string)
		if !ok || !canBody {
			return fail("unexpected response body")
		}
		res.Body.Close()
		res.Body = io.NopCloser(strings.NewReader(body))
		res.ContentLength = int64(len(body))
		res.Header.Set("Content-Length", strconv.Itoa(len(body)))
		res.Header.Del("Content-Encoding")
		res.TransferEncoding = nil
	}
	return res, nil
}
