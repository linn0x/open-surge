package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type cidrNode struct {
	children [2]uint32
	terminal bool
}

// cidrTrie is a binary prefix radix trie for O(32)/O(128) CIDR lookups.
type cidrTrie struct {
	nodes []cidrNode
}

func (t *cidrTrie) insert(addr []byte, bits int) {
	if len(t.nodes) == 0 {
		t.nodes = []cidrNode{{}}
	}
	cur := uint32(0)
	for i := 0; i < bits; i++ {
		if t.nodes[cur].terminal {
			return
		}
		bit := (addr[i>>3] >> (7 - (i & 7))) & 1
		next := t.nodes[cur].children[bit]
		if next == 0 {
			next = uint32(len(t.nodes))
			t.nodes[cur].children[bit] = next
			t.nodes = append(t.nodes, cidrNode{})
		}
		cur = next
	}
	t.nodes[cur].terminal = true
}

func (t *cidrTrie) contains(addr []byte) bool {
	if t == nil || len(t.nodes) == 0 {
		return false
	}
	if t.nodes[0].terminal {
		return true
	}
	cur := uint32(0)
	maxBits := len(addr) * 8
	for i := 0; i < maxBits; i++ {
		bit := (addr[i>>3] >> (7 - (i & 7))) & 1
		cur = t.nodes[cur].children[bit]
		if cur == 0 {
			return false
		}
		if t.nodes[cur].terminal {
			return true
		}
	}
	return false
}

type setIndex struct {
	exact, suffix            map[string]struct{}
	v4, v6                   *cidrTrie
	v4NoResolve, v6NoResolve *cidrTrie
	others                   []routeRule
	extended                 bool
}

// A routing decision reads one immutable collection, including when a logical
// predicate references the same set repeatedly on opposite sides of NOT.
type ruleSnapshot struct {
	sets     map[*setResource]*setIndex
	needsSNI bool
}

func (c *CoreConfig) storeRuleSnapshot(sets map[*setResource]*setIndex) {
	needsSNI := c.extendedRules
	for _, index := range sets {
		if index != nil && index.extended {
			needsSNI = true
			break
		}
	}
	c.published.Store(&ruleSnapshot{sets: sets, needsSNI: needsSNI})
}

func (c *CoreConfig) publishRules(resource *setResource) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retired {
		return
	}
	next := maps.Clone(c.published.Load().sets)
	next[resource] = resource.current.Load()
	c.storeRuleSnapshot(next)
}

func (c *CoreConfig) retireRules() {
	c.mu.Lock()
	c.retired = true
	c.mu.Unlock()
}

func (s *setIndex) matchesDomain(host string) bool {
	if _, ok := s.exact[host]; ok {
		return true
	}
	for host != "" {
		if _, ok := s.suffix[host]; ok {
			return true
		}
		_, tail, ok := strings.Cut(host, ".")
		if !ok {
			break
		}
		host = tail
	}
	return false
}

func (s *setIndex) matchesIP(addrs []netip.Addr) (netip.Addr, bool) {
	if s == nil {
		return netip.Addr{}, false
	}
	for _, ip := range addrs {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			if s.v4.contains(a4[:]) || s.v4NoResolve.contains(a4[:]) {
				return ip, true
			}
		} else if ip.Is6() {
			a16 := ip.As16()
			if s.v6.contains(a16[:]) || s.v6NoResolve.contains(a16[:]) {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}

type setResource struct {
	geo               *atomic.Pointer[geoDatabases]
	kind, path, cache string
	remote            bool
	mixedPort         int
	period            time.Duration
	modified          time.Time
	current           atomic.Pointer[setIndex]
}

func builtInRules(name string) ([]string, bool) {
	var entries []string
	switch name {
	case "LAN":
		entries = append(entries, "DOMAIN-SUFFIX,local")
		for _, cidr := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 224.0.0.0/4 ::1/128 fc00::/7 fe80::/10") {
			entries = append(entries, "IP-CIDR,"+cidr)
		}
	case "SYSTEM":
		for _, host := range strings.Fields("api.smoot.apple.com captive.apple.com xp.apple.com configuration.apple.com guzzoni.apple.com smp-device-content.apple.com aod.itunes.apple.com mesu.apple.com api.smoot.apple.cn gs-loc.apple.com mvod.itunes.apple.com streamingaudio.itunes.apple.com") {
			entries = append(entries, "DOMAIN,"+host)
		}
		for _, suffix := range strings.Fields("ess.apple.com push-apple.com.akadns.net push.apple.com lcdn-locator.apple.com lcdn-registration.apple.com ls.apple.com") {
			entries = append(entries, "DOMAIN-SUFFIX,"+suffix)
		}
		entries = append(entries, "PROCESS-NAME,trustd", "PROCESS-NAME,netbiosd")
	default:
		return nil, false
	}
	return entries, true
}

func (c *CoreConfig) bindRuleSets(r *routeRule, stack []string) error {
	for i := range r.children {
		if err := c.bindRuleSets(&r.children[i], stack); err != nil {
			return err
		}
	}
	if r.kind == "SCRIPT" && (c.Scripts[r.value] == nil || c.Scripts[r.value].Type != "rule") {
		return fmt.Errorf("unknown rule script %q", r.value)
	}
	if r.kind != "DOMAIN-SET" && r.kind != "RULE-SET" {
		return nil
	}
	name := r.value
	var inline []string
	var gotInline bool
	if r.kind == "RULE-SET" {
		if inline, gotInline = builtInRules(name); !gotInline {
			inline, gotInline = c.InlineSets[name]
		}
	}
	key := name
	resource := &setResource{kind: r.kind, geo: &c.geo, mixedPort: c.MixedPort, period: time.Duration(r.updateSeconds) * time.Second}
	if gotInline {
		key = "inline:" + name
	} else {
		u, err := url.Parse(name)
		if err != nil {
			return fmt.Errorf("invalid rule set reference")
		}
		if u.Scheme != "" {
			if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				return fmt.Errorf("invalid rule set URL scheme")
			}
			resource.path = name
			resource.remote = true
			if c.ProfileDirectory != "" {
				hash := sha256.Sum256([]byte(name))
				resource.cache = filepath.Join(c.ProfileDirectory, ".opensurge-cache", fmt.Sprintf("%x.list", hash))
			}
		} else {
			resource.path = name
			if !filepath.IsAbs(name) {
				if c.ProfileDirectory == "" {
					return fmt.Errorf("relative rule set %q needs a profile directory", name)
				}
				resource.path = filepath.Join(c.ProfileDirectory, name)
			}
			resource.path = filepath.Clean(resource.path)
		}
		key = resource.path
	}
	if slices.Contains(stack, key) {
		return fmt.Errorf("rule set cycle at %q", name)
	}
	if len(stack) >= 8 {
		return fmt.Errorf("rule sets may only nest eight levels")
	}
	if existing := c.resources[key]; existing != nil {
		if existing.kind != r.kind {
			return fmt.Errorf("a rule set and domain set cannot share a resource")
		}
		r.set = existing
		return nil
	}
	if gotInline {
		index, err := resource.parseSet(strings.NewReader(strings.Join(inline, "\n")), true)
		if err != nil {
			return err
		}
		for i := range index.others {
			if err := c.bindRuleSets(&index.others[i], append(stack, key)); err != nil {
				return err
			}
		}
		resource.current.Store(index)
	} else if err := resource.initialize(); err != nil {
		return fmt.Errorf("load %s: %w", r.kind, err)
	}
	r.set = resource
	c.resources[key] = resource
	return nil
}

func containsRuleSet(r routeRule) bool {
	if r.kind == "RULE-SET" || r.kind == "DOMAIN-SET" {
		return true
	}
	return slices.ContainsFunc(r.children, containsRuleSet)
}
func (r *setResource) parseSet(stream io.Reader, inline bool) (*setIndex, error) {
	geo := r.geo.Load()
	kind := r.kind
	idx := &setIndex{exact: map[string]struct{}{}, suffix: map[string]struct{}{}}
	input := bufio.NewScanner(stream)
	input.Buffer(make([]byte, 65536), 1024*1024)
	var valid bool
	var invalid int
	for n := 1; input.Scan(); n++ {
		line := strings.TrimSpace(strings.TrimPrefix(input.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if !valid && invalid == 0 && line[0] == '<' && strings.HasPrefix(http.DetectContentType([]byte(line)), "text/html") {
			return nil, fmt.Errorf("received an HTML document for %s", kind)
		}
		var pred routeRule
		var err error
		if kind == "DOMAIN-SET" {
			host := normalizedHost(line)
			pred.kind = "DOMAIN"
			if strings.HasPrefix(host, ".") {
				host = host[1:]
				pred.kind = "DOMAIN-SUFFIX"
			}
			if host == "" || strings.ContainsAny(host, " \t/:?#,*[]<>") || strings.Contains(host, "..") {
				err = fmt.Errorf("invalid domain")
			}
			pred.value = host
			pred.normalized = host
		} else {
			var fields []string
			if fields, err = ruleFields(line); err == nil {
				pred, err = compilePredicate(fields, 0)
			}
			if !inline && err == nil && containsRuleSet(pred) {
				err = fmt.Errorf("nested set requires an inline section")
			}
		}
		if err != nil {
			if inline {
				return nil, fmt.Errorf("inline rule set line %d: %w", n, err)
			}
			log.Printf("Skipping invalid %s entry at line %d: %v", kind, n, err)
			invalid++
			continue
		}
		valid = true
		if pred.usesExtendedHost() {
			idx.extended = true
			// Keep the flag with this entry. The plain-domain index also serves
			// rules which must ignore SNI.
			if pred.kind == "DOMAIN" || pred.kind == "DOMAIN-SUFFIX" {
				idx.others = append(idx.others, pred)
				continue
			}
		}
		switch pred.kind {
		case "DOMAIN":
			idx.exact[pred.normalized] = struct{}{}
		case "DOMAIN-SUFFIX":
			idx.suffix[pred.normalized] = struct{}{}
		case "IP-CIDR", "IP-CIDR6":
			if pred.prefix.Addr().Is4() {
				a4 := pred.prefix.Addr().As4()
				if pred.noResolve {
					if idx.v4NoResolve == nil {
						idx.v4NoResolve = &cidrTrie{}
					}
					idx.v4NoResolve.insert(a4[:], pred.prefix.Bits())
				} else {
					if idx.v4 == nil {
						idx.v4 = &cidrTrie{}
					}
					idx.v4.insert(a4[:], pred.prefix.Bits())
				}
			} else if pred.prefix.Addr().Is6() {
				a16 := pred.prefix.Addr().As16()
				if pred.noResolve {
					if idx.v6NoResolve == nil {
						idx.v6NoResolve = &cidrTrie{}
					}
					idx.v6NoResolve.insert(a16[:], pred.prefix.Bits())
				} else {
					if idx.v6 == nil {
						idx.v6 = &cidrTrie{}
					}
					idx.v6.insert(a16[:], pred.prefix.Bits())
				}
			}
		default:
			if err := geo.prepare(pred); err != nil {
				return nil, err
			}
			idx.others = append(idx.others, pred)
		}
	}
	if err := input.Err(); err != nil {
		return nil, err
	}
	if !valid && invalid != 0 {
		return nil, fmt.Errorf("no valid %s entries (%d invalid lines)", kind, invalid)
	}
	return idx, nil
}

const maxSetBytes = 64 << 20

func (r *setResource) loadLocal(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSetBytes {
		return fmt.Errorf("invalid rule set file or size")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSetBytes {
		return fmt.Errorf("invalid rule set file or size")
	}
	index, err := r.parseSet(io.LimitReader(f, maxSetBytes+1), false)
	if err != nil {
		return err
	}
	r.modified = info.ModTime()
	r.current.Store(index)
	return nil
}
func (r *setResource) initialize() error {
	if !r.remote {
		return r.loadLocal(r.path)
	}
	cached := r.cache != "" && r.loadLocal(r.cache) == nil
	if cached && (r.period < 0 || time.Since(r.modified) < r.period) {
		return nil
	}
	err := r.download(context.Background())
	if err != nil && cached {
		log.Printf("Using cached %s after resource download failed", r.kind)
		return nil
	}
	return err
}

func fetchSetURL(ctx context.Context, targetURL string, transport *http.Transport) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxSetBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxSetBytes {
		return nil, fmt.Errorf("rule set exceeds size limit")
	}
	return content, nil
}

func (r *setResource) download(ctx context.Context) error {
	// Try direct first so startup does not loop through the system proxy;
	// if direct fails and MixedPort is configured, retry once via local proxy.
	content, err := fetchSetURL(ctx, r.path, setTransport)
	if err != nil && r.mixedPort > 0 && ctx.Err() == nil {
		proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(r.mixedPort))}
		proxyTransport := &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   30 * time.Second,
		}
		defer proxyTransport.CloseIdleConnections()
		if proxied, proxyErr := fetchSetURL(ctx, r.path, proxyTransport); proxyErr == nil {
			content, err = proxied, nil
		}
	}
	if err != nil {
		return err
	}
	index, err := r.parseSet(bytes.NewReader(content), false)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.cache != "" {
		if err := storeSet(r.cache, content); err != nil {
			log.Printf("Could not cache %s: %v", r.kind, err)
		}
	}
	r.modified = time.Now()
	r.current.Store(index)
	return nil
}

var setTransport = &http.Transport{ForceAttemptHTTP2: true, IdleConnTimeout: 30 * time.Second}

func storeSet(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".list-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}
func (r *setResource) monitor(ctx context.Context, config *CoreConfig) {
	delay := 3 * time.Second
	if r.remote {
		if r.period < 0 {
			return
		}
		delay = max(time.Second, time.Until(r.modified.Add(r.period)))
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if r.remote {
			if err := r.download(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("Keeping previous %s after refresh failed", r.kind)
				delay = 30 * time.Second
			} else {
				config.publishRules(r)
				delay = max(time.Second, r.period)
			}
		} else if stat, err := os.Stat(r.path); err == nil && !stat.ModTime().Equal(r.modified) {
			if err := r.loadLocal(r.path); err != nil {
				log.Printf("Could not reload local %s: %v", r.kind, err)
			} else {
				config.publishRules(r)
			}
		}
		timer.Reset(delay)
	}
}
