package main

import (
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type RouteInput struct {
	Host, SourceIP, Process, SigningID, Network, Protocol string
	Hostname, SNI                                         string
	Port, SourcePort, InPort                              int
}

// Host is the dial target. Hostname is the name macOS associated with that
// connection. A name from ClientHello is only eligible for extended matching.
func (in RouteInput) policyHost() string {
	if in.Hostname != "" {
		return in.Hostname
	}
	return in.Host
}

type Decision struct {
	Policy, Leaf, Rule, Payload, Address string
	Chain                                []string
	RuleIndex                            int
}

func normalizedHost(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func (c *CoreConfig) Decide(ctx context.Context, in RouteInput, mode string, selections map[string]string) (Decision, error) {
	if c.udpProtection == "strict" && in.Network == "udp" && in.Port == 443 && in.Host != "" {
		return blockedUDP(in, "Block UDP/443"), nil
	}
	d, err := c.route(ctx, in, mode, selections)
	if err == nil && c.udpProtection == "guarded" && in.Network == "udp" && d.Leaf == "DIRECT" {
		// An explicit non-final DIRECT rule is the only exception. A group
		// selection, default route or direct mode is not an allow rule.
		if d.Policy != "DIRECT" || d.RuleIndex < 0 || c.compiled[d.RuleIndex].kind == "MATCH" {
			return blockedUDP(in, "UDP fallback blocked"), nil
		}
	}
	return d, err
}

func blockedUDP(in RouteInput, reason string) Decision {
	return Decision{Address: net.JoinHostPort(in.Host, strconv.Itoa(in.Port)), RuleIndex: -1, Rule: reason, Policy: "REJECT", Leaf: "REJECT", Chain: []string{"REJECT"}}
}

func (c *CoreConfig) route(ctx context.Context, in RouteInput, mode string, selections map[string]string) (Decision, error) {
	d := Decision{Address: net.JoinHostPort(in.Host, strconv.Itoa(in.Port)), RuleIndex: -1}
	if in.Host == "" || in.Port < 1 || in.Port > 65535 {
		return d, fmt.Errorf("invalid destination")
	}
	if name, ok := strings.CutSuffix(normalizedHost(in.Host), ".opensurge-device"); ok {
		if c.ManagedDevices[normalizedHost(name)] == nil {
			return d, fmt.Errorf("unknown self-managed device %q", name)
		}
		d.Policy, d.Rule = "DEVICE:"+name, "SelfManagedDevice"
		d.Leaf = d.Policy
		d.Chain = []string{d.Policy}
		d.Address = net.JoinHostPort("127.0.0.1", strconv.Itoa(in.Port))
		return d, nil
	}
	if name, ok := ponteHost(in.Host); ok {
		d.Policy, d.Rule = "DEVICE:"+name, "Ponte"
		d.Chain = []string{d.Policy}
		d.Leaf = d.Policy
		if c.localPonteDevice(name) {
			d.Chain = append(d.Chain, "DIRECT")
			d.Leaf = "DIRECT"
			d.Address = net.JoinHostPort("127.0.0.1", strconv.Itoa(in.Port))
		} else if bridge := c.ponteBridgeForHost(name); bridge != "" {
			d.Chain = append(d.Chain, bridge)
		}
		return d, nil
	}
	if mode == "" {
		mode = c.Mode
	}
	switch mode {
	case "direct":
		d.Policy, d.Rule = "DIRECT", "Direct"
	case "global":
		d.Policy, d.Rule = "GLOBAL", "Global"
	case "rule":
		state := matchState{preview: ctx.Value(previewKey{}) != nil, in: in, host: normalizedHost(in.policyHost()), sni: normalizedHost(in.SNI), snapshot: c.published.Load(), databases: c.geo.Load()}
		state.in.Host = in.policyHost()
		if state.in.Protocol == "" {
			state.in.Protocol = strings.ToUpper(in.Network)
		}
		if state.in.InPort == 0 {
			state.in.InPort = c.MixedPort
		}
		if ip, err := netip.ParseAddr(in.Host); err == nil {
			state.addresses = []netip.Addr{ip.Unmap()}
		}
		for i := 0; i < len(c.compiled); i++ {
			if run := c.domainRuns[i]; run != nil {
				i = run.firstMatch(state.host)
				if i == run.end {
					i--
					continue
				}
			}
			r := c.compiled[i]
			match, pin, err := c.match(ctx, &state, r)
			if err != nil {
				last := len(c.compiled) - 1
				if !state.destinationDNSFailed || !c.compiled[last].dnsFailed || ctx.Err() != nil {
					return d, err
				}
				i, r, match = last, c.compiled[last], true
			}
			if match {
				d.RuleIndex = i
				d.Policy = r.policy
				d.Rule = r.label
				d.Payload = r.value
				if pin.IsValid() {
					d.Address = net.JoinHostPort(pin.String(), strconv.Itoa(in.Port))
				}
				break
			}
		}
	default:
		return d, fmt.Errorf("invalid mode %q", mode)
	}
	chain, err := c.ResolvePolicy(ctx, d.Policy, in.policyHost(), selections)
	if err != nil {
		return d, err
	}
	d.Chain = chain
	d.Leaf = chain[len(chain)-1]
	if devicePolicy(d.Leaf) {
		if p := c.Ponte.DeviceBridges[normalizedHost(strings.TrimPrefix(d.Leaf, "DEVICE:"))]; p != "" {
			d.Chain = append(d.Chain, p)
		}
	}
	return d, nil
}

func (c *CoreConfig) pick(name, host string, selections map[string]string) string {
	return c.pickFor(name, host, selections, false)
}
func (c *CoreConfig) pickFor(name, host string, selections map[string]string, preview bool) string {
	if name == "GLOBAL" {
		if selected := selections[name]; c.knownChoice(selected) {
			return selected
		}
		return "DIRECT"
	}
	g, ok := c.groupByName[name]
	if !ok {
		return ""
	}
	choices := c.choices()
	if member := choices.pinned[name]; member != "" {
		return member
	}
	if sg := c.smartGroups[name]; sg != nil {
		order, _ := c.smart.rank(sg, g.Proxies, host, choices.avoided, preview)
		return order[0]
	}
	if g.Type == "select" {
		if selected := selections[name]; selected != "" {
			if g.selectionMembers != nil {
				if _, ok := g.selectionMembers[selected]; ok {
					return selected
				}
			} else if slices.Contains(g.Proxies, selected) {
				return selected
			}
		}
		return g.Proxies[0]
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	results := c.health[name]
	members := make([]string, 0, len(g.Proxies))
	for _, m := range g.Proxies {
		delay, measured := results[m]
		if !measured || delay >= 0 {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		members = g.Proxies
	}
	if len(choices.avoided) > 0 {
		preferred := make([]string, 0, len(members))
		for _, member := range members {
			if !choices.avoided[member] {
				preferred = append(preferred, member)
			}
		}
		if len(preferred) > 0 {
			members = preferred
		}
	}
	switch g.Type {
	case "url-test":
		best := members[0]
		for _, m := range members[1:] {
			old, okOld := results[best]
			new, okNew := results[m]
			if okNew && new >= 0 && (!okOld || old < 0 || new+time.Duration(g.Tolerance)*time.Millisecond < old) {
				best = m
			}
		}
		return best
	case "load-balance":
		h := fnv.New32a()
		_, _ = h.Write([]byte(normalizedHost(host)))
		return members[int(uint64(h.Sum32())%uint64(len(members)))]
	default:
		return members[0]
	}
}
func (c *CoreConfig) CurrentGroup(name string, selections map[string]string) string {
	return c.pick(name, "", selections)
}
func isRejectPolicy(name string) bool {
	switch name {
	case "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP":
		return true
	default:
		return false
	}
}

var (
	cgnatPrefix   = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix = netip.MustParsePrefix("0.0.0.0/8")
)

func isLANIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || cgnatPrefix.Contains(ip) || thisNetPrefix.Contains(ip)
}

func (c *CoreConfig) ResolvePolicy(ctx context.Context, name, host string, selections map[string]string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var chain []string
	for {
		chain = append(chain, name)
		if devicePolicy(name) {
			if c.localPonteDevice(strings.TrimPrefix(name, "DEVICE:")) {
				chain = append(chain, "DIRECT")
			}
			return chain, nil
		}
		if name == "DIRECT" || isRejectPolicy(name) {
			return chain, nil
		}
		if _, ok := c.policies[name]; ok {
			return chain, nil
		}
		if sg := c.smartGroups[name]; ctx.Value(previewKey{}) == nil && sg != nil && c.groupByName[name].Evaluate && c.choices().pinned[name] == "" {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-sg.ready:
			}
		}
		name = c.pickFor(name, host, selections, ctx.Value(previewKey{}) != nil)
		if name == "" {
			return nil, fmt.Errorf("unknown policy %s", chain[len(chain)-1])
		}
	}
}

// Checks are scoped to a config generation. The owner cancels ctx at reload.
func (c *CoreConfig) RunHealthChecks(ctx context.Context, selections func() map[string]string) {
	for _, resource := range c.resources {
		if resource.path != "" {
			go resource.monitor(ctx, c)
		}
	}
	for _, group := range c.groupByName {
		if group.Type == "select" {
			continue
		}
		if group.Type == "smart" {
			go c.monitorSmart(ctx, group, selections)
			continue
		}
		go func(g GroupConfig) {
			timer := time.NewTimer(0)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
				var selected map[string]string
				if selections != nil {
					selected = selections()
				}
				c.probeGroup(ctx, g, g.Proxies, probeOptions{}, selected)
				timer.Reset(time.Duration(g.Interval) * time.Second)
			}
		}(group)
	}
}

type probeTimeoutKey struct{}

type probeOptions struct {
	url     string
	timeout time.Duration
}

func validProbeURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

func validProbeSeconds(seconds float64) bool {
	return seconds >= 0 && seconds <= float64(math.MaxInt64/int64(time.Second))
}

func requestedProbeOptions(raw string, milliseconds int) (probeOptions, error) {
	if raw != "" && !validProbeURL(raw) {
		return probeOptions{}, fmt.Errorf("expected an HTTP or HTTPS URL")
	}
	if milliseconds < 0 || uint64(milliseconds) > math.MaxInt64/uint64(time.Millisecond) {
		return probeOptions{}, fmt.Errorf("invalid probe timeout")
	}
	return probeOptions{raw, time.Duration(milliseconds) * time.Millisecond}, nil
}

func (c *CoreConfig) effectiveProbe(policy string, explicit probeOptions, group GroupConfig) probeOptions {
	p := c.policies[policy]
	if explicit.url == "" {
		switch {
		case p.TestURL != "":
			explicit.url = p.TestURL
		case group.URL != "":
			explicit.url = group.URL
		default:
			explicit.url = c.ProxyTestURL
		}
	}
	if explicit.timeout == 0 {
		switch {
		case p.TestTimeout > 0:
			explicit.timeout = time.Duration(p.TestTimeout * float64(time.Second))
		case c.TestTimeout > 0:
			explicit.timeout = time.Duration(c.TestTimeout * float64(time.Second))
		case group.Name != "":
			explicit.timeout = 4 * time.Second
		default:
			explicit.timeout = 5 * time.Second
		}
	}
	return explicit
}

func (c *CoreConfig) probePolicy(ctx context.Context, policy string, options probeOptions, selection map[string]string, acceptHTTPError bool) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, probeTimeoutKey{}, options.timeout), options.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, options.url, nil)
	if err != nil {
		return 0, err
	}
	chain, err := c.ResolvePolicy(ctx, policy, req.URL.Hostname(), selection)
	if err != nil {
		return 0, err
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
		return c.DialSelected(ctx, network, addr, chain[len(chain)-1], selection)
	}}
	defer transport.CloseIdleConnections()
	start := time.Now()
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if !acceptHTTPError && (resp.StatusCode < 200 || resp.StatusCode >= 400) {
		return 0, fmt.Errorf("probe HTTP %d", resp.StatusCode)
	}
	return time.Since(start), nil
}

type matchState struct {
	preview              bool
	destinationDNSFailed bool
	databases            *geoDatabases
	geo                  geoMatch
	snapshot             *ruleSnapshot
	scriptResults        map[string]bool
	noResolve            bool
	in                   RouteInput
	host                 string
	sni                  string
	extended             bool
	addresses            []netip.Addr
}

func (c *CoreConfig) match(ctx context.Context, state *matchState, r routeRule) (bool, netip.Addr, error) {
	in := state.in
	if r.extended && !state.extended {
		state.extended = true
		defer func() { state.extended = false }()
	}
	var matched bool
	var pin netip.Addr
	switch r.kind {
	case "USER-AGENT", "URL-REGEX":
		info, _ := ctx.Value(httpInfoKey{}).(httpInfo)
		value := info.URL
		if r.kind == "USER-AGENT" {
			value = info.Agent
		}
		matched = value != "" && r.expression.MatchString(value)
	case "SCRIPT":
		if state.preview {
			return false, pin, previewBlocked(r, "script execution")
		}
		matched = c.scriptMatches(ctx, state, r)
	case "MATCH":
		matched = true
	case "RULE-SET", "DOMAIN-SET":
		set := state.snapshot.sets[r.set]
		if set == nil {
			return false, netip.Addr{}, nil
		}
		if set.matchesDomain(state.host) || (state.extended && state.sni != "" && set.matchesDomain(state.sni)) {
			return true, pin, nil
		}
		if state.addresses != nil {
			if ip, ok := set.matchesIP(state.addresses); ok {
				return true, ip, nil
			}
		}
		old := state.noResolve
		state.noResolve = old || r.noResolve
		defer func() { state.noResolve = old }()
		for _, child := range set.others {
			ok, ip, err := c.match(ctx, state, child)
			if ok || err != nil {
				return ok, ip, err
			}
		}
		if state.addresses == nil && !state.noResolve && (set.v4 != nil || set.v6 != nil) {
			var err error
			if state.preview {
				return false, pin, previewBlocked(r, "an IP (supply host=IP and hostname=domain)")
			}
			state.addresses, err = c.lookup(ctx, in.Host)
			if err != nil {
				state.destinationDNSFailed = true
				return false, netip.Addr{}, err
			}
		}
		if state.addresses != nil {
			if ip, ok := set.matchesIP(state.addresses); ok {
				return true, ip, nil
			}
		}
	case "AND", "OR", "NOT":
		for _, sub := range r.children {
			ok, childIP, err := c.match(ctx, state, sub)
			if err != nil {
				return false, netip.Addr{}, err
			}
			if r.kind == "NOT" {
				return !ok, netip.Addr{}, nil
			}
			if r.kind == "OR" && ok {
				return true, childIP, nil
			}
			if r.kind == "AND" && !ok {
				return false, netip.Addr{}, nil
			}
			if childIP.IsValid() {
				pin = childIP
			}
		}
		matched = r.kind == "AND"
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX":
		matched = r.matchesHost(state.host) || (state.extended && state.sni != "" && r.matchesHost(state.sni))
	case "HOSTNAME-TYPE":
		ip, err := netip.ParseAddr(state.host)
		kind := "DOMAIN"
		switch {
		case err == nil && ip.Is4():
			kind = "IPv4"
		case err == nil && ip.Is6():
			kind = "IPv6"
		case !strings.Contains(state.host, "."):
			kind = "SIMPLE"
		}
		matched = r.value == kind
	case "PROTOCOL":
		matched = r.value == in.Protocol || r.value == "UDP" && (in.Protocol == "QUIC" || in.Protocol == "STUN") || r.value == "TCP" && (in.Protocol == "HTTP" || in.Protocol == "HTTPS" || in.Protocol == "MTProto")
	case "PROCESS-NAME":
		matched = in.Process != "" && (strings.EqualFold(in.Process, r.value) || strings.EqualFold(filepath.Base(in.Process), r.value)) ||
			in.SigningID != "" && strings.EqualFold(in.SigningID, r.value)
	case "SRC-IP-CIDR":
		src, _ := netip.ParseAddr(in.SourceIP)
		matched = r.prefix.Contains(src.Unmap())
	case "SUBNET":
		if r.prefix.IsValid() && in.SourceIP != "" {
			if src, err := netip.ParseAddr(in.SourceIP); err == nil {
				matched = r.prefix.Contains(src.Unmap())
			}
		}
	case "DST-PORT", "SRC-PORT", "IN-PORT":
		port := in.Port
		if r.kind == "SRC-PORT" {
			port = in.SourcePort
		}
		if r.kind == "IN-PORT" {
			port = in.InPort
		}
		matched = port >= r.firstPort && port <= r.lastPort
	case "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN":
		if state.addresses == nil {
			if r.noResolve || state.noResolve {
				return false, netip.Addr{}, nil
			}
			var err error
			if state.preview {
				return false, pin, previewBlocked(r, "an IP (supply host=IP and hostname=domain)")
			}
			state.addresses, err = c.lookup(ctx, in.Host)
			if err != nil {
				state.destinationDNSFailed = true
				return false, netip.Addr{}, err
			}
		}
		switch r.kind {
		case "IP-CIDR", "IP-CIDR6":
			for _, ip := range state.addresses {
				if r.prefix.Contains(ip) {
					return true, ip, nil
				}
			}
		case "GEOIP", "IP-ASN":
			if r.kind == "GEOIP" && (r.normalized == "LAN" || r.normalized == "PRIVATE") {
				for _, ip := range state.addresses {
					if isLANIP(ip) {
						return true, ip, nil
					}
				}
				break
			}
			ip := geoAddress(state.addresses)
			ok, err := state.databases.matches(r, ip, &state.geo)
			if ok || err != nil {
				return ok, ip, err
			}
		}
	}
	return matched, pin, nil
}

func (r *routeRule) matchesHost(host string) bool {
	switch r.kind {
	case "DOMAIN":
		return host == r.normalized
	case "DOMAIN-SUFFIX":
		return host == r.normalized || strings.HasSuffix(host, "."+r.normalized)
	case "DOMAIN-KEYWORD":
		return strings.Contains(host, r.normalized)
	case "DOMAIN-WILDCARD":
		ok, _ := path.Match(r.normalized, host)
		return ok
	case "DOMAIN-REGEX":
		return host != "" && r.expression.MatchString(host)
	}
	return false
}
