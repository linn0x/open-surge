package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsCacheMaxEntries = 2048
	dnsMinTTL          = 30 * time.Second
	dnsMaxTTL          = 600 * time.Second
	dnsDefaultTTL      = 120 * time.Second
)

type dnsCacheKey struct {
	scope   string
	network string
	host    string
}

type dnsCacheRecord struct {
	Host      string   `json:"host"`
	Addresses []string `json:"addresses"`
	TTL       int      `json:"ttl"`
	ExpiresAt string   `json:"expiresAt"`
}

type dnsCacheEntry struct {
	key       dnsCacheKey
	host      string
	addrs     []netip.Addr
	ttl       time.Duration
	expiresAt time.Time
	elem      *list.Element
}

type dnsCache struct {
	mu      sync.Mutex
	entries map[dnsCacheKey]*dnsCacheEntry
	lru     *list.List
}

func newDNSCache() *dnsCache {
	return &dnsCache{
		entries: make(map[dnsCacheKey]*dnsCacheEntry),
		lru:     list.New(),
	}
}

func clampDNSTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return dnsDefaultTTL
	}
	if ttl < dnsMinTTL {
		return dnsMinTTL
	}
	if ttl > dnsMaxTTL {
		return dnsMaxTTL
	}
	return ttl
}

func (dc *dnsCache) get(key dnsCacheKey, now time.Time) ([]netip.Addr, bool) {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	e, ok := dc.entries[key]
	if !ok {
		return nil, false
	}
	if !now.Before(e.expiresAt) {
		dc.lru.Remove(e.elem)
		delete(dc.entries, key)
		return nil, false
	}
	dc.lru.MoveToFront(e.elem)
	return slices.Clone(e.addrs), true
}

func (dc *dnsCache) set(key dnsCacheKey, host string, addrs []netip.Addr, ttl time.Duration, now time.Time) {
	if len(addrs) == 0 {
		return
	}
	ttl = clampDNSTTL(ttl)
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if e, ok := dc.entries[key]; ok {
		e.host = host
		e.addrs = slices.Clone(addrs)
		e.ttl = ttl
		e.expiresAt = now.Add(ttl)
		dc.lru.MoveToFront(e.elem)
		return
	}
	if len(dc.entries) >= dnsCacheMaxEntries {
		if back := dc.lru.Back(); back != nil {
			dc.lru.Remove(back)
			delete(dc.entries, back.Value.(*dnsCacheEntry).key)
		}
	}
	e := &dnsCacheEntry{
		key:       key,
		host:      host,
		addrs:     slices.Clone(addrs),
		ttl:       ttl,
		expiresAt: now.Add(ttl),
	}
	e.elem = dc.lru.PushFront(e)
	dc.entries[key] = e
}

func (dc *dnsCache) flush() int {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	count := len(dc.entries)
	clear(dc.entries)
	dc.lru.Init()
	return count
}

func (dc *dnsCache) snapshot(now time.Time) []dnsCacheRecord {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	records := make([]dnsCacheRecord, 0, len(dc.entries))
	for el := dc.lru.Front(); el != nil; {
		next := el.Next()
		e := el.Value.(*dnsCacheEntry)
		if !now.Before(e.expiresAt) {
			dc.lru.Remove(el)
			delete(dc.entries, e.key)
			el = next
			continue
		}
		addrs := make([]string, len(e.addrs))
		for i, ip := range e.addrs {
			addrs[i] = ip.String()
		}
		rem := int(e.expiresAt.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		records = append(records, dnsCacheRecord{
			Host:      e.host,
			Addresses: addrs,
			TTL:       rem,
			ExpiresAt: e.expiresAt.UTC().Format(time.RFC3339),
		})
		el = next
	}
	return records
}

type flightCall struct {
	done chan struct{}
	ips  []netip.Addr
	err  error
}

type flightGroup struct {
	mu    sync.Mutex
	calls map[dnsCacheKey]*flightCall
}

func (g *flightGroup) do(ctx context.Context, key dnsCacheKey, fn func() ([]netip.Addr, error)) ([]netip.Addr, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[dnsCacheKey]*flightCall)
	}
	if call, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.done:
			return slices.Clone(call.ips), call.err
		}
	}
	call := &flightCall{done: make(chan struct{})}
	g.calls[key] = call
	g.mu.Unlock()

	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.calls, key)
			g.mu.Unlock()
			close(call.done)
		}()
		call.ips, call.err = fn()
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-call.done:
		return slices.Clone(call.ips), call.err
	}
}

type dnsTTLKey struct{}

type dnsTTLTracker struct {
	minSeconds atomic.Uint32
}

func (t *dnsTTLTracker) observe(answer []byte) {
	if t == nil {
		return
	}
	var p dnsmessage.Parser
	if _, err := p.Start(answer); err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if h.TTL > 0 && (h.Type == dnsmessage.TypeA || h.Type == dnsmessage.TypeAAAA) {
			for {
				cur := t.minSeconds.Load()
				if cur != 0 && cur <= h.TTL {
					break
				}
				if t.minSeconds.CompareAndSwap(cur, h.TTL) {
					break
				}
			}
		}
		if err := p.SkipAnswer(); err != nil {
			break
		}
	}
}

func (t *dnsTTLTracker) duration() time.Duration {
	if t == nil {
		return 0
	}
	secs := t.minSeconds.Load()
	if secs == 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

type persistentDoQ struct {
	mu       sync.Mutex
	endpoint string
	cfg      *tls.Config
	lookup   bootstrapLookup
	conn     quic.Connection
	closed   bool
}

func (d *persistentDoQ) getConn(ctx context.Context) (quic.Connection, bool, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, false, net.ErrClosed
	}
	if d.conn != nil && d.conn.Context().Err() == nil {
		conn := d.conn
		d.mu.Unlock()
		return conn, true, nil
	}
	d.mu.Unlock()

	addresses, err := upstreamAddresses(ctx, d.endpoint, d.lookup)
	if err != nil {
		return nil, false, err
	}
	var conn quic.Connection
	qcfg := &quic.Config{KeepAlivePeriod: 15 * time.Second}
	for _, address := range addresses {
		conn, err = quic.DialAddr(ctx, address, d.cfg, qcfg)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, false, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = conn.CloseWithError(0, "")
		return nil, false, net.ErrClosed
	}
	if d.conn != nil && d.conn.Context().Err() == nil {
		existing := d.conn
		d.mu.Unlock()
		_ = conn.CloseWithError(0, "")
		return existing, true, nil
	}
	if d.conn != nil {
		_ = d.conn.CloseWithError(0, "")
	}
	d.conn = conn
	d.mu.Unlock()
	return conn, false, nil
}

func (d *persistentDoQ) invalidate(conn quic.Connection) {
	d.mu.Lock()
	if d.conn == conn {
		d.conn = nil
	}
	d.mu.Unlock()
	_ = conn.CloseWithError(0, "")
}

func (d *persistentDoQ) exchange(ctx context.Context, query []byte) ([]byte, error) {
	for attempt := range 2 {
		conn, reused, err := d.getConn(ctx)
		if err != nil {
			return nil, err
		}
		answer, err := d.queryStream(ctx, conn, query)
		if err == nil {
			return answer, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		d.invalidate(conn)
		if !reused || attempt == 1 {
			return nil, err
		}
	}
	return nil, errors.New("DoQ query failed")
}

func (d *persistentDoQ) queryStream(ctx context.Context, conn quic.Connection, query []byte) ([]byte, error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	id := binary.BigEndian.Uint16(query)
	// RFC 9250 requires a zero DNS ID, each stream carries a single outstanding query.
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	frame = append(frame, query...)
	binary.BigEndian.PutUint16(frame[2:], 0)
	if _, err = stream.Write(frame); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if err = stream.Close(); err != nil {
		return nil, err
	}
	answer, err := readDNSFrame(stream)
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(answer) != 0 {
		return nil, fmt.Errorf("nonzero DoQ response ID")
	}
	binary.BigEndian.PutUint16(answer, id)
	return answer, nil
}

func (d *persistentDoQ) Close() error {
	d.mu.Lock()
	d.closed = true
	conn := d.conn
	d.conn = nil
	d.mu.Unlock()
	if conn != nil {
		return conn.CloseWithError(0, "")
	}
	return nil
}

func (c *CoreConfig) ensureDNSCache() *dnsCache {
	if c.dnsCache == nil {
		c.mu.Lock()
		if c.dnsCache == nil {
			c.dnsCache = newDNSCache()
		}
		c.mu.Unlock()
	}
	return c.dnsCache
}

func (c *CoreConfig) retireDNS() {
	c.mu.Lock()
	closers := c.dnsClosers
	c.dnsClosers = nil
	c.mu.Unlock()
	for _, cl := range closers {
		_ = cl.Close()
	}
}

func (c *CoreConfig) flushDNSCache() int {
	if c.dnsCache == nil {
		return 0
	}
	return c.dnsCache.flush()
}

func (c *CoreConfig) dnsCacheSnapshot() []dnsCacheRecord {
	if c.dnsCache == nil {
		return []dnsCacheRecord{}
	}
	return c.dnsCache.snapshot(time.Now())
}

func (c *CoreConfig) dnsServers() []string {
	servers := make([]string, 0, len(c.DNS.Nameserver)+len(c.DNS.Encrypted))
	if c.DNS.Enable {
		servers = append(servers, c.DNS.Nameserver...)
		servers = append(servers, c.DNS.Encrypted...)
	}
	if len(servers) == 0 {
		servers = append(servers, "system")
	}
	return servers
}

func (c *CoreConfig) compileDNS() error {
	c.dnsCache = newDNSCache()
	plain := []*net.Resolver{}
	var encrypted []string
	if c.DNS.Enable {
		encrypted = append(encrypted, c.DNS.Encrypted...)
		for _, server := range c.DNS.Nameserver {
			if strings.Contains(server, "://") && !strings.HasPrefix(server, "udp://") && server != "system://" {
				encrypted = append(encrypted, server)
				continue
			}
			if !c.ipv6Enabled() {
				host := strings.TrimPrefix(server, "udp://")
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
					continue
				}
			}
			resolver, closer, err := makeResolverWithCloser(server, nil, false)
			if err != nil {
				c.retireDNS()
				return err
			}
			if closer != nil {
				c.dnsClosers = append(c.dnsClosers, closer)
			}
			plain = append(plain, resolver)
		}
	}
	if len(plain) == 0 {
		plain = []*net.Resolver{net.DefaultResolver}
	}
	bootstrap := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return c.lookupWith(ctx, host, plain)
	}
	if len(encrypted) == 0 {
		c.resolvers = plain
	} else {
		for _, server := range encrypted {
			if !strings.Contains(server, "://") || strings.HasPrefix(server, "udp://") || strings.HasPrefix(server, "system://") {
				c.retireDNS()
				return fmt.Errorf("encrypted DNS requires a supported upstream URL")
			}
			resolver, closer, err := makeResolverWithCloser(server, bootstrap, c.DNS.SkipVerify)
			if err != nil {
				c.retireDNS()
				return err
			}
			if closer != nil {
				c.dnsClosers = append(c.dnsClosers, closer)
			}
			c.resolvers = append(c.resolvers, resolver)
		}
	}

	for name, value := range c.Hosts {
		name = normalizedHost(name)
		m := hostMapping{suffix: strings.TrimPrefix(name, "*."), wildcard: strings.HasPrefix(name, "*.")}
		if m.suffix == "" || strings.Contains(m.suffix, "*") {
			c.retireDNS()
			return fmt.Errorf("invalid host mapping %q", name)
		}
		if scriptName, found := strings.CutPrefix(value, "script:"); found {
			j := c.Scripts[scriptName]
			if j == nil || j.Type != "dns" {
				c.retireDNS()
				return fmt.Errorf("unknown DNS script %q", scriptName)
			}
			m.script = scriptName
			c.mappings = append(c.mappings, m)
			continue
		}
		if spec, found := strings.CutPrefix(value, "server:"); found {
			m.serverSpec = spec
			bootstrapKey := dnsBootstrapMapping{suffix: m.suffix, wildcard: m.wildcard}
			for _, part := range strings.Split(spec, ",") {
				srv := strings.TrimSpace(part)
				srv = strings.TrimSpace(strings.TrimPrefix(srv, "server:"))
				if srv == "" {
					c.retireDNS()
					return fmt.Errorf("host %s: empty DNS server", name)
				}
				if strings.EqualFold(srv, "syslib") {
					srv = "system"
				}
				var hostBootstrap bootstrapLookup
				if strings.Contains(srv, "://") && !strings.HasPrefix(srv, "udp://") && !strings.HasPrefix(srv, "system://") {
					if u, err := url.Parse(srv); err == nil && net.ParseIP(u.Hostname()) == nil {
						hostBootstrap = func(ctx context.Context, host string) ([]netip.Addr, error) {
							return bootstrap(context.WithValue(ctx, bootstrapKey, true), host)
						}
					}
				}
				resolver, closer, err := makeResolverWithCloser(srv, hostBootstrap, c.DNS.SkipVerify)
				if err != nil {
					c.retireDNS()
					return fmt.Errorf("host %s: %w", name, err)
				}
				if closer != nil {
					c.dnsClosers = append(c.dnsClosers, closer)
				}
				m.resolvers = append(m.resolvers, resolver)
				// These peers can resolve a sibling's hostname without entering this mapping again.
				if hostBootstrap == nil {
					m.bootstrapResolvers = append(m.bootstrapResolvers, resolver)
				}
			}
			c.mappings = append(c.mappings, m)
			continue
		}
		for _, s := range strings.Split(value, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil {
				c.retireDNS()
				return fmt.Errorf("host %s: expected IP address", name)
			}
			m.addrs = append(m.addrs, ip.Unmap())
		}
		c.mappings = append(c.mappings, m)
	}
	sort.Slice(c.mappings, func(i, j int) bool {
		if c.mappings[i].wildcard != c.mappings[j].wildcard {
			return !c.mappings[i].wildcard
		}
		return len(c.mappings[i].suffix) > len(c.mappings[j].suffix)
	})
	return nil
}

func (c *CoreConfig) ipv6Enabled() bool { return c.IPv6 == nil || *c.IPv6 }

type bootstrapLookup func(context.Context, string) ([]netip.Addr, error)

// An upstream hostname may itself match the mapping whose server is being dialed.
type dnsBootstrapMapping struct {
	suffix   string
	wildcard bool
}

// Keep TLS authentication tied to the configured hostname when using bootstrap IPs.
func upstreamAddresses(ctx context.Context, addr string, lookup bootstrapLookup) ([]string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if lookup == nil {
		return []string{addr}, nil
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("DNS upstream %s has no addresses", host)
	}
	return out, nil
}

func makeResolver(s string, lookup bootstrapLookup, skipVerify bool) (*net.Resolver, error) {
	resolver, _, err := makeResolverWithCloser(s, lookup, skipVerify)
	return resolver, err
}

func makeResolverWithCloser(s string, lookup bootstrapLookup, skipVerify bool) (*net.Resolver, io.Closer, error) {
	if s == "system://" || s == "system" || strings.EqualFold(s, "syslib") {
		return net.DefaultResolver, nil, nil
	}
	if !strings.Contains(s, "://") {
		if ip, err := netip.ParseAddr(s); err == nil {
			s = "udp://" + net.JoinHostPort(ip.String(), "53")
		} else {
			s = "udp://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.Fragment != "" {
		return nil, nil, fmt.Errorf("invalid DNS upstream")
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "tls", "quic":
			port = "853"
		case "https", "h3":
			port = "443"
		default:
			port = "53"
		}
	}
	if p, e := strconv.Atoi(port); e != nil || p < 1 || p > 65535 {
		return nil, nil, fmt.Errorf("invalid DNS port")
	}
	endpoint := net.JoinHostPort(u.Hostname(), port)
	cfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: skipVerify}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		addresses, err := upstreamAddresses(ctx, addr, lookup)
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			var conn net.Conn
			conn, err = dialer.DialContext(ctx, network, address)
			if err == nil {
				return conn, nil
			}
		}
		return nil, err
	}
	switch u.Scheme {
	case "udp", "tcp", "tls":
		return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if u.Scheme == "udp" {
				return dial(ctx, network, endpoint)
			}
			raw, err := dial(ctx, "tcp", endpoint)
			if err != nil || u.Scheme == "tcp" {
				return raw, err
			}
			conn := tls.Client(raw, cfg)
			if err := conn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return conn, nil
		}}, nil, nil
	case "quic":
		cfg.NextProtos = []string{"doq"}
		cfg.MinVersion = tls.VersionTLS13
		doq := &persistentDoQ{endpoint: endpoint, cfg: cfg, lookup: lookup}
		return dnsExchangeResolver(doq.exchange), doq, nil
	case "https", "h3":
		h3 := u.Scheme == "h3"
		u.Scheme = "https"
		var rt http.RoundTripper
		var closer io.Closer
		if h3 {
			h3Transport := &http3.Transport{TLSClientConfig: cfg, Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, qcfg *quic.Config) (quic.EarlyConnection, error) {
				addresses, err := upstreamAddresses(ctx, addr, lookup)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					conn, e := quic.DialAddrEarly(ctx, address, tlsCfg, qcfg)
					if e == nil {
						return conn, nil
					}
					err = e
				}
				return nil, err
			}}
			rt = h3Transport
			closer = h3Transport
		} else {
			transport := &http.Transport{DialContext: dial, TLSClientConfig: cfg, ForceAttemptHTTP2: true, IdleConnTimeout: 30 * time.Second}
			rt = transport
			closer = closerFunc(func() error {
				transport.CloseIdleConnections()
				return nil
			})
		}
		return dnsExchangeResolver(func(ctx context.Context, query []byte) ([]byte, error) {
			req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(query))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			resp, err := rt.RoundTrip(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				return nil, fmt.Errorf("DNS HTTP status %d", resp.StatusCode)
			}
			answer, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
			if err != nil || len(answer) > 65535 || len(answer) < 12 {
				return nil, fmt.Errorf("invalid DNS response")
			}
			return answer, nil
		}), closer, nil
	default:
		return nil, nil, fmt.Errorf("unsupported DNS transport %s", u.Scheme)
	}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	if n < 12 {
		return nil, fmt.Errorf("invalid DNS length")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

func dnsExchangeResolver(exchange func(context.Context, []byte) ([]byte, error)) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		local, pipe := net.Pipe()
		go func() {
			defer pipe.Close()
			tracker, _ := ctx.Value(dnsTTLKey{}).(*dnsTTLTracker)
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			d, _ := ctx.Deadline()
			_ = pipe.SetDeadline(d)
			query, err := readDNSFrame(pipe)
			if err != nil {
				return
			}
			answer, err := exchange(ctx, query)
			if err != nil {
				return
			}
			tracker.observe(answer)
			if _, err = pipe.Write(binary.BigEndian.AppendUint16(nil, uint16(len(answer)))); err == nil {
				_, _ = pipe.Write(answer)
			}
		}()
		return local, nil
	}}
}

func (c *CoreConfig) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return c.lookupWithScope(ctx, host, c.resolvers, "default", "ip")
}

func (c *CoreConfig) lookupWith(ctx context.Context, host string, resolvers []*net.Resolver) ([]netip.Addr, error) {
	scope := "bootstrap"
	if len(resolvers) > 0 && len(c.resolvers) > 0 && &resolvers[0] == &c.resolvers[0] {
		scope = "default"
	}
	return c.lookupWithScope(ctx, host, resolvers, scope, "ip")
}

func (c *CoreConfig) lookupWithScope(ctx context.Context, host string, resolvers []*net.Resolver, scope, network string) ([]netip.Addr, error) {
	if strings.HasSuffix(normalizedHost(host), ".opensurge-device") {
		return nil, fmt.Errorf("self-managed device addresses resolve on the authenticated peer")
	}
	if name, ok := ponteHost(host); ok {
		ip, err := c.ponteAddress(name)
		if err != nil {
			return nil, err
		}
		return []netip.Addr{ip}, nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	name := normalizedHost(host)
	for _, m := range c.mappings {
		if !m.wildcard && m.suffix == name || m.wildcard && strings.HasSuffix(name, "."+m.suffix) {
			if m.script != "" {
				addrs, fallback, err := c.scriptLookup(ctx, m.script, name)
				if !fallback || err != nil {
					return addrs, err
				}
				break
			}
			if len(m.resolvers) > 0 {
				if ctx.Value(dnsBootstrapMapping{suffix: m.suffix, wildcard: m.wildcard}) != nil {
					if len(m.bootstrapResolvers) > 0 {
						return c.resolveUpstreamsWithScope(ctx, host, m.bootstrapResolvers, "bootstrap-host:"+m.suffix, network)
					}
					continue
				}
				return c.resolveUpstreamsWithScope(ctx, host, m.resolvers, "host:"+m.suffix, network)
			}
			return m.addrs, nil
		}
	}
	return c.resolveUpstreamsWithScope(ctx, host, resolvers, scope, network)
}

func (c *CoreConfig) resolveUpstreams(ctx context.Context, host string, resolvers []*net.Resolver) ([]netip.Addr, error) {
	scope := "custom"
	if len(resolvers) > 0 && len(c.resolvers) > 0 && &resolvers[0] == &c.resolvers[0] {
		scope = "default"
	}
	return c.resolveUpstreamsWithScope(ctx, host, resolvers, scope, "ip")
}

func (c *CoreConfig) resolveUpstreamsWithScope(ctx context.Context, host string, resolvers []*net.Resolver, scope, network string) ([]netip.Addr, error) {
	if c.IPv6 != nil && !*c.IPv6 {
		if network == "ip6" {
			return nil, fmt.Errorf("IPv6 DNS is disabled for %s", host)
		}
		network = "ip4"
	}
	norm := normalizedHost(host)
	key := dnsCacheKey{scope: scope, network: network, host: norm}
	cache := c.ensureDNSCache()
	if ips, ok := cache.get(key, time.Now()); ok {
		return ips, nil
	}
	return c.dnsFlight.do(ctx, key, func() ([]netip.Addr, error) {
		if ips, ok := cache.get(key, time.Now()); ok {
			return ips, nil
		}
		tracker := &dnsTTLTracker{}
		flightCtx, cancel := context.WithTimeout(context.WithValue(context.WithoutCancel(ctx), dnsTTLKey{}, tracker), 6*time.Second)
		defer cancel()
		ips, err := c.queryUpstreams(flightCtx, host, network, resolvers)
		if err != nil {
			return nil, err
		}
		cache.set(key, norm, ips, tracker.duration(), time.Now())
		return ips, nil
	})
}

func (c *CoreConfig) queryUpstreams(ctx context.Context, host, network string, resolvers []*net.Resolver) ([]netip.Addr, error) {
	type result struct {
		ips []netip.Addr
		err error
	}
	out := make(chan result, len(resolvers))
	for _, r := range resolvers {
		go func(resolver *net.Resolver) {
			ips, err := resolver.LookupNetIP(ctx, network, host)
			ips = c.physicalDNSAnswers(host, ips)
			out <- result{ips, err}
		}(r)
	}
	var last error
	for range resolvers {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-out:
			if len(r.ips) > 0 && r.err == nil {
				return r.ips, nil
			}
			last = r.err
		}
	}
	if last == nil {
		last = fmt.Errorf("no addresses for %s", host)
	}
	return nil, last
}
