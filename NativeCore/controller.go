package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func reply(w http.ResponseWriter, status int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}
func bad(w http.ResponseWriter, e error) { reply(w, 400, object{"message": e.Error()}) }
func readBody(w http.ResponseWriter, req *http.Request, out any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, 32<<20))
	if err := dec.Decode(out); err != nil {
		return err
	}
	var tail any
	if err := dec.Decode(&tail); err != io.EOF {
		return errors.New("unexpected content after JSON object")
	}
	return nil
}
func (r *Runtime) ControllerHandler() http.Handler {
	mux := http.NewServeMux()
	r.scriptEndpoints(mux)
	r.automaticEndpoints(mux)
	r.moduleEndpoints(mux)
	r.previewEndpoints(mux)
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, req *http.Request) {
		reply(w, 200, object{"version": "open-surge-core/0.4", "engine": "Open Surge"})
	})
	mux.HandleFunc("GET /connections", func(w http.ResponseWriter, req *http.Request) { reply(w, 200, r.connections()) })
	mux.HandleFunc("DELETE /connections/{id}", func(w http.ResponseWriter, req *http.Request) {
		id := req.PathValue("id")
		r.mu.RLock()
		f := r.active[id]
		r.mu.RUnlock()
		if f == nil {
			reply(w, 404, object{"message": "connection has ended"})
			return
		}
		_ = f.Close()
		reply(w, 200, object{})
	})
	mux.HandleFunc("POST /rules/reset", func(w http.ResponseWriter, req *http.Request) {
		if rc := r.counter.Load(); rc != nil {
			for i := range rc.hits {
				atomic.StoreUint64(&rc.hits[i], 0)
			}
		} else {
			r.mu.Lock()
			clear(r.ruleHits)
			r.mu.Unlock()
		}
		reply(w, 200, object{})
	})
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, req *http.Request) {
		c, _, _ := r.snapshot()
		rules := make([]object, 0, len(c.Rules))
		for i, line := range c.Rules {
			rules = append(rules, object{"index": i, "rule": line})
		}
		reply(w, 200, object{"rules": rules})
	})
	mux.HandleFunc("GET /proxies", func(w http.ResponseWriter, req *http.Request) {
		c, _, sel := r.snapshot()
		reply(w, 200, object{"proxies": policyList(c, sel)})
	})
	mux.HandleFunc("PUT /proxies/{group}", func(w http.ResponseWriter, req *http.Request) {
		var b struct{ Name string }
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		if err := r.choose(req.PathValue("group"), b.Name); err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{})
	})
	mux.HandleFunc("GET /proxies/{policy}/delay", r.probe)
	mux.HandleFunc("GET /configs", func(w http.ResponseWriter, req *http.Request) {
		r.mu.RLock()
		port, mode, revision := r.config.MixedPort, r.mode, r.configRevision
		countryPath := r.config.geo.Load().countryPath
		r.mu.RUnlock()
		reply(w, 200, object{"mixed-port": port, "mode": mode, "revision": revision, "geoip-country-database": countryPath, "profile-rule-editor": r.moduleBridge != nil})
	})
	mux.HandleFunc("PUT /geoip/country", r.updateCountryDatabase)
	mux.HandleFunc("PATCH /configs", r.setMode)
	mux.HandleFunc("PUT /configs", func(w http.ResponseWriter, req *http.Request) {
		var b struct{ Payload string }
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		cfg, err := parseConfig([]byte(b.Payload))
		if err == nil {
			err = r.reload(cfg)
		}
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{})
	})
	mux.HandleFunc("GET /history", func(w http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		items, cursor := r.recentSnapshotAfter(query.Get("cursor"))
		if items == nil {
			reply(w, 200, object{"unchanged": true, "cursor": cursor})
			return
		}
		slices.Reverse(items)
		body := object{"connections": items}
		if query.Has("cursor") {
			body["cursor"] = cursor
		}
		reply(w, 200, body)
	})
	mux.HandleFunc("GET /v1/outbound", func(w http.ResponseWriter, req *http.Request) {
		_, mode, _ := r.snapshot()
		if mode == "global" {
			mode = "proxy"
		}
		reply(w, 200, object{"mode": mode})
	})
	mux.HandleFunc("POST /v1/outbound", r.setMode)
	mux.HandleFunc("GET /v1/policies", func(w http.ResponseWriter, req *http.Request) {
		c, _, _ := r.snapshot()
		ps := []string{"DIRECT", "REJECT"}
		gs := []string{}
		for _, p := range c.Proxies {
			ps = append(ps, p.Name)
		}
		for _, g := range c.Groups {
			gs = append(gs, g.Name)
		}
		reply(w, 200, object{"proxies": ps, "policy-groups": gs})
	})
	mux.HandleFunc("GET /v1/policy_groups/select", func(w http.ResponseWriter, req *http.Request) {
		c, _, sel := r.snapshot()
		group := req.URL.Query().Get("group_name")
		_, kind := groupMembers(c, group)
		if kind != "select" {
			bad(w, errors.New("unknown selection group"))
			return
		}
		reply(w, 200, object{"policy": c.CurrentGroup(group, sel)})
	})
	mux.HandleFunc("POST /v1/policy_groups/select", func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Group  string `json:"group_name"`
			Policy string
		}
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		if err := r.choose(b.Group, b.Policy); err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{"policy": b.Policy})
	})
	r.registerSurgeAPI(mux)
	r.registerDebugListener(mux)
	r.registerGateway(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		c, _, _ := r.snapshot()
		key, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		if !ok {
			key = req.Header.Get("X-Key")
		}
		if c.Secret == "" || subtle.ConstantTimeCompare([]byte(key), []byte(c.Secret)) != 1 {
			reply(w, 401, object{"message": "unauthorized"})
			return
		}
		if req.Method == http.MethodPost && req.URL.Path == "/v1/policy_groups/test" {
			r.handlePolicyGroupTest(w, req)
			return
		}
		mux.ServeHTTP(w, req)
	})
}
func (r *Runtime) connections() object {
	r.mu.RLock()
	records := make([]flowRecord, 0, len(r.active))
	for _, c := range r.active {
		records = append(records, c.snapshot("Active", time.Time{}))
	}
	cfg, mode, selected := r.config, r.mode, r.currentSelections()
	if selected == nil {
		selected = maps.Clone(r.selections)
	}
	notices := slices.Clone(r.notices)
	rc := r.counter.Load()
	var ruleHits []uint64
	if rc == nil || rc.cfg != cfg {
		ruleHits = slices.Clone(r.ruleHits)
	}
	r.mu.RUnlock()

	sort.Slice(records, func(i, j int) bool { return records[i].started.After(records[j].started) })
	active := make([]object, len(records))
	for i, entry := range records {
		active[i] = entry.object()
	}
	current := make(map[string]string, len(cfg.Groups)+1)
	for _, g := range cfg.Groups {
		current[g.Name] = cfg.CurrentGroup(g.Name, selected)
	}
	current["GLOBAL"] = cfg.CurrentGroup("GLOBAL", selected)
	if rc != nil && rc.cfg == cfg {
		ruleHits = make([]uint64, len(rc.hits))
		for i := range rc.hits {
			ruleHits[i] = atomic.LoadUint64(&rc.hits[i])
		}
	}
	return object{"scriptNotices": notices, "mode": mode, "selections": current, "ruleHits": ruleHits, "connections": active, "uploadTotal": atomic.LoadInt64(&r.up), "downloadTotal": atomic.LoadInt64(&r.down)}
}
func policyList(c *CoreConfig, sel map[string]string) object {
	result := object{}
	choices := c.choices()
	for _, p := range []string{"DIRECT", "REJECT"} {
		result[p] = object{"type": p, "name": p, "avoided": choices.avoided[p]}
	}
	for _, p := range c.Proxies {
		result[p.Name] = object{"type": p.Type, "name": p.Name, "avoided": choices.avoided[p.Name]}
	}
	global, _ := groupMembers(c, "GLOBAL")
	selected := sel["GLOBAL"]
	if selected == "" {
		selected = "DIRECT"
	}
	result["GLOBAL"] = object{"type": "select", "name": "GLOBAL", "all": global, "now": selected}
	for _, g := range c.Groups {
		result[g.Name] = object{"type": g.Type, "name": g.Name, "all": g.Proxies, "now": c.CurrentGroup(g.Name, sel), "pinned": choices.pinned[g.Name], "avoided": choices.avoided[g.Name]}
	}
	return result
}
func (r *Runtime) setMode(w http.ResponseWriter, req *http.Request) {
	var b struct{ Mode string }
	if err := readBody(w, req, &b); err != nil {
		bad(w, err)
		return
	}
	if b.Mode == "proxy" {
		b.Mode = "global"
	}
	if !slices.Contains([]string{"direct", "global", "rule"}, b.Mode) {
		bad(w, errors.New("invalid outbound mode"))
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		reply(w, 503, object{"message": "engine is stopping"})
		return
	}
	r.mode = b.Mode
	r.mu.Unlock()
	if req.URL.Path == "/v1/outbound" && b.Mode == "global" {
		b.Mode = "proxy"
	}
	reply(w, 200, object{"mode": b.Mode})
}
func (r *Runtime) probe(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	target, err := url.Parse(q.Get("url"))
	if err != nil || target.Hostname() == "" || target.Scheme != "http" && target.Scheme != "https" {
		bad(w, errors.New("expected an HTTP or HTTPS URL"))
		return
	}
	timeout, _ := strconv.Atoi(q.Get("timeout"))
	if timeout <= 0 || timeout > 30000 {
		timeout = 5000
	}
	ctx, cancel := context.WithTimeout(req.Context(), time.Duration(timeout)*time.Millisecond)
	defer cancel()
	c, _, sel := r.snapshot()
	if g := c.groupByName[req.PathValue("policy")]; g.Type == "smart" {
		results := c.probeGroup(ctx, g, g.Proxies, target.String(), sel)
		best := time.Duration(-1)
		for _, delay := range results {
			if delay >= 0 && (best < 0 || delay < best) {
				best = delay
			}
		}
		if best < 0 {
			reply(w, 502, object{"message": "all smart group probes failed"})
			return
		}
		reply(w, 200, object{"delay": max(int64(1), best.Milliseconds())})
		return
	}
	chain, err := c.ResolvePolicy(ctx, req.PathValue("policy"), target.Hostname(), sel)
	if err != nil || len(chain) == 0 {
		bad(w, errors.New("unknown or unavailable policy"))
		return
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return c.DialSelected(ctx, network, address, chain[len(chain)-1], sel)
	}}
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	outbound, err := http.NewRequestWithContext(ctx, "GET", target.String(), nil)
	if err != nil {
		bad(w, err)
		return
	}
	start := time.Now()
	res, err := client.Do(outbound)
	if err != nil {
		reply(w, 502, object{"message": err.Error()})
		return
	}
	res.Body.Close()
	reply(w, 200, object{"delay": max(1, time.Since(start).Milliseconds())})
}
