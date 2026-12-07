package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

type scriptAnswer struct {
	addrs   []netip.Addr
	expires time.Time
}

func (c *CoreConfig) scriptLookup(ctx context.Context, script, domain string) ([]netip.Addr, bool, error) {
	c.dnsScriptMu.Lock()
	entry := c.scriptCache[domain]
	c.dnsScriptMu.Unlock()
	if time.Now().Before(entry.expires) {
		return entry.addrs, false, nil
	}
	result, err := c.executeScript(ctx, script, object{"$domain": domain})
	if err != nil {
		return nil, false, err
	}
	var list []netip.Addr
	kind := ""
	for _, field := range []string{"address", "addresses", "server", "servers"} {
		v, ok := result[field]
		if !ok {
			continue
		}
		if kind != "" {
			return nil, false, errors.New("DNS script returned multiple result types")
		}
		kind = field
		values := []any{v}
		if field == "addresses" || field == "servers" {
			values, ok = v.([]any)
			if !ok || len(values) == 0 {
				return nil, false, errors.New("expected DNS script address list")
			}
		}
		for _, value := range values {
			text, ok := value.(string)
			ip, e := netip.ParseAddr(text)
			if !ok || e != nil {
				return nil, false, errors.New("invalid DNS script address")
			}
			list = append(list, ip.Unmap())
		}
	}
	if kind == "" {
		return nil, true, nil
	}
	if kind == "server" || kind == "servers" {
		var servers []*net.Resolver
		for _, ip := range list {
			r, e := makeResolver(net.JoinHostPort(ip.String(), "53"), nil, false)
			if e != nil {
				return nil, false, e
			}
			servers = append(servers, r)
		}
		addrs, e := c.resolveUpstreams(ctx, domain, servers)
		return addrs, false, e
	}
	if seconds, ok := result["ttl"].(float64); ok && seconds > 0 {
		c.dnsScriptMu.Lock()
		if c.scriptCache == nil {
			c.scriptCache = make(map[string]scriptAnswer)
		}
		now := time.Now()
		if len(c.scriptCache) >= 4096 {
			for k, v := range c.scriptCache {
				if !now.Before(v.expires) {
					delete(c.scriptCache, k)
				}
			}
		}
		if len(c.scriptCache) < 4096 {
			c.scriptCache[domain] = scriptAnswer{list, now.Add(time.Duration(min(seconds, 2147483647) * float64(time.Second)))}
		}
		c.dnsScriptMu.Unlock()
	}
	return list, false, nil
}
