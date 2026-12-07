package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Explicitly exclude non-global ranges which IsGlobalUnicast includes.
var virtualDNSReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("3fff::/20"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func eligibleDNSIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (!ip.Is4() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, p := range virtualDNSReserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func (c *CoreConfig) prepareVirtualDNSBypass() {
	c.virtualDNSBypass = make(map[string]bool)
	add := func(s string) {
		if strings.Contains(s, "://") {
			u, err := url.Parse(s)
			if err != nil {
				return
			}
			s = u.Hostname()
		} else if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		}
		if h := enhancedDNSName(s); h != "" {
			c.virtualDNSBypass[h] = true
		}
	}
	for _, p := range c.Proxies {
		add(p.Server)
	}
	for _, host := range c.ResourceDNSHosts {
		add(host)
	}
	for _, r := range c.resources {
		if r.remote {
			add(r.path)
		}
	}
	for _, script := range c.Scripts {
		if script != nil && strings.Contains(script.Path, "://") {
			add(script.Path)
		}
	}
	for _, servers := range [][]string{c.DNS.Nameserver, c.DNS.Encrypted} {
		for _, s := range servers {
			add(s)
		}
	}
	for _, m := range c.mappings {
		for _, s := range strings.Split(m.serverSpec, ",") {
			add(strings.TrimSpace(strings.TrimPrefix(s, "server:")))
		}
	}
}

func (c *CoreConfig) realDNSName(name string) bool {
	if !strings.Contains(name, ".") || c.virtualDNSBypass[name] {
		return true
	}
	for _, suffix := range []string{".local", ".localhost", ".localdomain", ".lan", ".internal", ".home.arpa", ".in-addr.arpa", ".ip6.arpa", ".opensurge-device", ".sgponte"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	for _, m := range c.mappings {
		if m.suffix == name && !m.wildcard || m.wildcard && strings.HasSuffix(name, "."+m.suffix) {
			return true
		}
	}
	for _, p := range c.AlwaysRealIP {
		p = normalizedHost(strings.TrimSpace(p))
		excluded := strings.HasPrefix(p, "-")
		if match, _ := path.Match(strings.TrimPrefix(p, "-"), name); match {
			return !excluded
		}
	}
	return false
}

const typeSVCB = dnsmessage.Type(64)
const typeHTTPS = dnsmessage.Type(65)

// Return address offsets in an HTTPS/SVCB RDATA. Its TargetName is always
// uncompressed (RFC 9460). Leave ECH, ALPN, port and all other keys intact.
func svcAddressOffsets(b []byte) (v4, v6 []int, ok bool) {
	if len(b) < 3 || binary.BigEndian.Uint16(b) == 0 {
		return nil, nil, false
	}
	i := 2
	for {
		if i >= len(b) || i-2 > 254 {
			return nil, nil, false
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(b) {
			return nil, nil, false
		}
		i += n
	}
	last := -1
	for i < len(b) {
		if len(b)-i < 4 {
			return nil, nil, false
		}
		key, n := int(binary.BigEndian.Uint16(b[i:])), int(binary.BigEndian.Uint16(b[i+2:]))
		i += 4
		if key <= last || n > len(b)-i {
			return nil, nil, false
		}
		last = key
		switch key {
		case 4, 6:
			size := 4
			if key == 6 {
				size = 16
			}
			if n == 0 || n%size != 0 {
				return nil, nil, false
			}
			for j := i; j < i+n; j += size {
				if size == 4 {
					v4 = append(v4, j)
				} else {
					v6 = append(v6, j)
				}
			}
		}
		i += n
	}
	return v4, v6, true
}

func plainDNSOptions(packet dnsmessage.Message) bool {
	if packet.CheckingDisabled || packet.AuthenticData && packet.Response || packet.OpCode != 0 || packet.Truncated || packet.RCode != dnsmessage.RCodeSuccess {
		return false
	}
	for _, section := range [][]dnsmessage.Resource{packet.Answers, packet.Authorities, packet.Additionals} {
		for _, rr := range section {
			switch rr.Header.Type {
			case 24, 43, 46, 47, 48, 50, 51, 249, 250:
				return false // signatures, proofs and TSIG/TKEY
			case dnsmessage.TypeOPT:
				if rr.Header.TTL != 0 {
					return false
				} // extended RCODE, EDNS version or DNSSEC OK
			}
		}
	}
	return true
}

func (s *virtualDNSPool) rewrite(c *CoreConfig, query, answer []byte) []byte {
	var q, a dnsmessage.Message
	if q.Unpack(query) != nil || a.Unpack(answer) != nil || q.Response || !a.Response || q.ID != a.ID ||
		len(q.Questions) != 1 || len(a.Questions) != 1 || !plainDNSOptions(q) || !plainDNSOptions(a) {
		return answer
	}
	question, echo := q.Questions[0], a.Questions[0]
	name := enhancedDNSName(question.Name.String())
	if name == "" || !strings.EqualFold(echo.Name.String(), question.Name.String()) || question.Type != echo.Type ||
		question.Class != dnsmessage.ClassINET || echo.Class != question.Class || c.realDNSName(name) {
		return answer
	}
	switch question.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, typeHTTPS, typeSVCB:
	default:
		return answer
	}
	// Flatten CNAME chains into a response owned by the question. Otherwise
	// resolver caches can hand one CDN alias to unrelated hostnames.
	cnames := map[string]string{}
	ttl := uint32(virtualTTL)
	for _, rr := range a.Answers {
		if rr.Header.Class != question.Class {
			return answer
		}
		if cname, ok := rr.Body.(*dnsmessage.CNAMEResource); ok {
			owner := normalizedHost(rr.Header.Name.String())
			dest := enhancedDNSName(cname.CNAME.String())
			if dest == "" || cnames[owner] != "" || c.realDNSName(dest) {
				return answer
			}
			cnames[owner] = dest
			ttl = min(ttl, rr.Header.TTL)
		}
	}
	terminal := name
	for steps := 0; cnames[terminal] != ""; steps++ {
		if steps >= 16 {
			return answer
		}
		terminal = cnames[terminal]
	}
	var out []dnsmessage.Resource
	changed := false
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.leases == 0 {
		return answer
	}
	replace := func(b []byte) bool {
		real, ok := netip.AddrFromSlice(b)
		if !ok || !eligibleDNSIP(real) {
			return false
		}
		alias, ok := s.assign(virtualDestination{name, real}, now)
		if !ok {
			return false
		}
		copy(b, alias.AsSlice())
		changed = true
		return true
	}
	for _, rr := range a.Answers {
		if rr.Header.Type == dnsmessage.TypeCNAME {
			continue
		}
		if rr.Header.Type != question.Type || normalizedHost(rr.Header.Name.String()) != terminal {
			return answer
		}
		rr.Header.Name = question.Name
		rr.Header.TTL = min(ttl, rr.Header.TTL)
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			if rr.Header.Length != 4 || !replace(b.A[:]) {
				return answer
			}
		case *dnsmessage.AAAAResource:
			if rr.Header.Length != 16 || !replace(b.AAAA[:]) {
				return answer
			}
		case *dnsmessage.UnknownResource:
			b.Data = bytes.Clone(b.Data)
			v4, v6, ok := svcAddressOffsets(b.Data)
			if !ok {
				return answer
			}
			for _, off := range v4 {
				if !replace(b.Data[off : off+4]) {
					return answer
				}
			}
			for _, off := range v6 {
				if !replace(b.Data[off : off+16]) {
					return answer
				}
			}
		default:
			return answer
		}
		out = append(out, rr)
	}
	if !changed {
		return answer
	}
	a.Answers = out
	a.Authorities = nil
	var opt []dnsmessage.Resource
	for _, rr := range a.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			opt = append(opt, rr)
		}
	}
	a.Additionals = opt
	packed, err := a.Pack()
	if err != nil || len(packed) > 65535 {
		return answer
	}
	return packed
}

// The system resolver may return an answer cached before it knew this name
// belongs to a proxy or a DNS bootstrap peer. Strip unknown synthetic IPs
// and restore only a binding issued for the very name the core looked up.
func (c *CoreConfig) physicalDNSAnswers(host string, ips []netip.Addr) []netip.Addr {
	out := ips[:0]
	for _, ip := range ips {
		ip = ip.Unmap()
		if c.virtualDNS != nil && isVirtualIP(ip) {
			target, ok := c.virtualDNS.restore(ip)
			if ok {
				if target.name != normalizedHost(host) {
					continue
				}
				ip = target.ip
			} else if c.virtualDNS.reserved(ip) {
				continue
			}
		}
		out = append(out, ip)
	}
	return out
}
