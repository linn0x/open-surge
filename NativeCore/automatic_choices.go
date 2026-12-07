package main

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
)

// Updates run under Runtime.mu. Each published table is immutable, so readers
// can keep a consistent view of the pin and all avoidance marks while planning.
type automaticChoices struct {
	pinned  map[string]string
	avoided map[string]bool
}

var emptyAutomaticChoices = automaticChoices{map[string]string{}, map[string]bool{}}

func (c *CoreConfig) choices() *automaticChoices {
	if p := c.automatic.Load(); p != nil {
		return p
	}
	return &emptyAutomaticChoices
}

func (p *automaticChoices) copy() *automaticChoices {
	return &automaticChoices{maps.Clone(p.pinned), maps.Clone(p.avoided)}
}

func (p *automaticChoices) forConfig(cfg *CoreConfig) *automaticChoices {
	next := p.copy()
	for group, member := range next.pinned {
		g := cfg.groupByName[group]
		if g.Type == "select" || !slices.Contains(g.Proxies, member) {
			delete(next.pinned, group)
		}
	}
	for member := range next.avoided {
		if !cfg.knownChoice(member) {
			delete(next.avoided, member)
		}
	}
	return next
}

func (c *CoreConfig) knownChoice(name string) bool {
	_, group := c.groupByName[name]
	_, policy := c.policies[name]
	return group || policy || name == "DIRECT" || name == "REJECT"
}

func (p *automaticChoices) avoidedList() []string {
	names := slices.AppendSeq([]string{}, maps.Keys(p.avoided))
	slices.Sort(names)
	return names
}

func (c *CoreConfig) retestGroup(ctx context.Context, name string, selected map[string]string) ([]string, error) {
	g, ok := c.groupByName[name]
	if !ok || g.Type == "select" {
		return nil, errors.New("unknown automatic group")
	}
	results := c.probeGroup(ctx, g, g.Proxies, probeOptions{}, selected)
	available := []string{}
	for _, member := range g.Proxies {
		if delay, ok := results[member]; ok && delay >= 0 {
			available = append(available, member)
		}
	}
	return available, ctx.Err()
}

func (r *Runtime) automaticEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/policy_groups/test", func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Name string `json:"group_name"`
		}
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		c, _, selected := r.snapshot()
		available, err := c.retestGroup(req.Context(), b.Name, selected)
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{"available": available})
	})
	mux.HandleFunc("GET /v1/policies/avoided", func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := r.snapshot()
		reply(w, 200, object{"policies": c.choices().avoidedList()})
	})
	mux.HandleFunc("POST /v1/policies/avoided", func(w http.ResponseWriter, req *http.Request) {
		var b struct {
			Member  string `json:"policy_name"`
			Avoided *bool
			Clear   bool
		}
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.closed {
			reply(w, 503, object{"message": "engine is stopping"})
			return
		}
		cfg := r.config
		next := cfg.choices().copy()
		switch {
		case b.Clear && b.Member == "" && b.Avoided == nil:
			clear(next.avoided)
		case !b.Clear && cfg.knownChoice(b.Member) && b.Avoided != nil:
			if *b.Avoided {
				next.avoided[b.Member] = true
			} else {
				delete(next.avoided, b.Member)
			}
		default:
			bad(w, errors.New("expected an existing policy and avoided flag, or clear"))
			return
		}
		cfg.automatic.Store(next)
		reply(w, 200, object{"policies": next.avoidedList()})
	})
}
