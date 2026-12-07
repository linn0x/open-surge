package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"
)

// Project the proxy flow onto the documented request API. Only fields observed
// by the transport are returned; a CONNECT tunnel does not expose inner URLs.
func apiRequest(flow object) object {
	id, _ := strconv.ParseUint(flow["id"].(string), 10, 64)
	meta := flow["metadata"].(object)
	chain := flow["chains"].([]string)
	start, _ := time.Parse(time.RFC3339Nano, flow["start"].(string))
	out := object{"id": id, "remoteHost": meta["host"], "remotePort": meta["destinationPort"], "sourceAddress": meta["sourceIP"], "sourcePort": meta["sourcePort"],
		"processPath": meta["process"], "creationDate": float64(start.UnixMilli()) / 1000, "rule": flow["rule"], "rulePayload": flow["rulePayload"],
		"inBytes": flow["download"], "outBytes": flow["upload"], "status": flow["status"], "interface": meta["type"], "network": meta["network"]}
	if len(chain) > 0 {
		out["policyName"] = chain[0]
		out["finalPolicy"] = chain[len(chain)-1]
	}
	if ip, ok := meta["destinationIP"]; ok {
		out["remoteAddress"] = ip
	}
	if end, ok := flow["end"].(string); ok {
		ended, _ := time.Parse(time.RFC3339Nano, end)
		out["endDate"] = float64(ended.UnixMilli()) / 1000
	}
	return out
}

func (r *Runtime) registerSurgeAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /device-connectivity", r.deviceStatus)
	mux.HandleFunc("POST /v1/ponte/restart", func(w http.ResponseWriter, _ *http.Request) { bad(w, errors.New("Ponte server is not enabled")) })
	mux.HandleFunc("GET /v1/outbound/global", func(w http.ResponseWriter, _ *http.Request) {
		c, _, sel := r.snapshot()
		reply(w, 200, object{"policy": c.CurrentGroup("GLOBAL", sel)})
	})
	mux.HandleFunc("POST /v1/outbound/global", func(w http.ResponseWriter, req *http.Request) {
		var b struct{ Policy string }
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		if err := r.choose("GLOBAL", b.Policy); err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{"policy": b.Policy})
	})
	mux.HandleFunc("GET /v1/requests/active", func(w http.ResponseWriter, _ *http.Request) {
		flows := r.connections()["connections"].([]object)
		records := make([]object, 0, len(flows))
		for _, f := range flows {
			records = append(records, apiRequest(f))
		}
		reply(w, 200, object{"requests": records})
	})
	mux.HandleFunc("GET /v1/requests/recent", func(w http.ResponseWriter, _ *http.Request) {
		recent := r.recentSnapshot()
		records := make([]object, 0, len(recent))
		for i := len(recent) - 1; i >= 0; i-- {
			records = append(records, apiRequest(recent[i]))
		}
		reply(w, 200, object{"requests": records})
	})
	mux.HandleFunc("POST /v1/requests/kill", func(w http.ResponseWriter, req *http.Request) {
		var b struct{ ID json.Number }
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		r.mu.RLock()
		f := r.active[b.ID.String()]
		r.mu.RUnlock()
		if f == nil {
			bad(w, errors.New("request is no longer active"))
			return
		}
		f.Close()
		reply(w, 200, object{})
	})
	mux.HandleFunc("GET /v1/dns", func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := r.snapshot()
		reply(w, 200, object{"records": c.dnsCacheSnapshot(), "servers": c.dnsServers()})
	})
	mux.HandleFunc("POST /v1/dns/flush", func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := r.snapshot()
		reply(w, 200, object{"flushed": c.flushDNSCache()})
	})
	mux.HandleFunc("GET /v1/traffic", func(w http.ResponseWriter, _ *http.Request) {
		r.mu.RLock()
		active := len(r.active)
		r.mu.RUnlock()
		reply(w, 200, object{
			"uploadTotal":       atomic.LoadInt64(&r.up),
			"downloadTotal":     atomic.LoadInt64(&r.down),
			"activeConnections": active,
		})
	})
	mux.HandleFunc("GET /v1/policy_groups", func(w http.ResponseWriter, _ *http.Request) {
		c, _, sel := r.snapshot()
		groups := make(map[string]object, len(c.Groups)+1)
		for _, g := range c.Groups {
			groups[g.Name] = object{
				"type":    g.Type,
				"name":    g.Name,
				"proxies": g.Proxies,
				"now":     c.CurrentGroup(g.Name, sel),
			}
		}
		global, _ := groupMembers(c, "GLOBAL")
		groups["GLOBAL"] = object{
			"type":    "select",
			"name":    "GLOBAL",
			"proxies": global,
			"now":     c.CurrentGroup("GLOBAL", sel),
		}
		reply(w, 200, groups)
	})
	mux.HandleFunc("POST /v1/policies/test", func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Policy  string `json:"policy_name"`
			URL     string `json:"url"`
			Timeout int    `json:"timeout"`
		}
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		if b.Policy == "" {
			bad(w, errors.New("policy_name is required"))
			return
		}
		targetURL := b.URL
		if targetURL == "" {
			targetURL = "http://www.gstatic.com/generate_204"
		}
		u, err := url.Parse(targetURL)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			bad(w, errors.New("expected an HTTP or HTTPS URL"))
			return
		}
		timeout := b.Timeout
		if timeout <= 0 || timeout > 30000 {
			timeout = 5000
		}
		ctx, cancel := context.WithTimeout(req.Context(), time.Duration(timeout)*time.Millisecond)
		defer cancel()
		c, _, sel := r.snapshot()
		if g, ok := c.groupByName[b.Policy]; ok && g.Type == "smart" {
			results := c.probeGroup(ctx, g, g.Proxies, targetURL, sel)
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
		if !c.knownChoice(b.Policy) && b.Policy != "GLOBAL" {
			bad(w, errors.New("unknown policy"))
			return
		}
		elapsed, err := c.probePolicy(ctx, b.Policy, targetURL, sel)
		if err != nil {
			reply(w, 502, object{"message": err.Error()})
			return
		}
		reply(w, 200, object{"delay": max(int64(1), elapsed.Milliseconds())})
	})
}

func (r *Runtime) handlePolicyGroupTest(w http.ResponseWriter, req *http.Request) {
	var b struct {
		Name string `json:"group_name"`
	}
	if err := readBody(w, req, &b); err != nil {
		bad(w, err)
		return
	}
	c, _, selected := r.snapshot()
	g, ok := c.groupByName[b.Name]
	if !ok || g.Type == "select" {
		bad(w, errors.New("unknown automatic group"))
		return
	}
	results := c.probeGroup(req.Context(), g, g.Proxies, g.URL, selected)
	if err := req.Context().Err(); err != nil {
		bad(w, err)
		return
	}
	available := []string{}
	delays := make(map[string]int64, len(g.Proxies))
	for _, member := range g.Proxies {
		if delay, ok := results[member]; ok && delay >= 0 {
			available = append(available, member)
			delays[member] = max(int64(1), delay.Milliseconds())
		} else {
			delays[member] = -1
		}
	}
	reply(w, 200, object{"available": available, "delays": delays})
}
