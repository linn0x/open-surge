package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type routeProtocolKey struct{}

func withRouteProtocol(ctx context.Context, protocol string) context.Context {
	return context.WithValue(ctx, routeProtocolKey{}, protocol)
}
func routeProtocol(ctx context.Context) string {
	p, _ := ctx.Value(routeProtocolKey{}).(string)
	return p
}

func identifyDatagram(b []byte) string {
	if len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:8]) == 0x2112a442 {
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n%4 == 0 && n+20 == len(b) {
			return "STUN"
		}
	}
	if len(b) >= 7 && b[0]&0xc0 == 0xc0 {
		v := binary.BigEndian.Uint32(b[1:5])
		dlen := int(b[5])
		sidx := 6 + dlen
		if (v == 1 || v == 0x6b3343cf || v == 0xff00001d) && dlen <= 20 && sidx < len(b) && b[sidx] <= 20 && sidx+1+int(b[sidx]) < len(b) {
			return "QUIC"
		}
	}
	return "UDP"
}

// Commas delimit fields only at the current parenthesis level and outside quotes.
func ruleFields(line string) ([]string, error) {
	var f []string
	start, depth := 0, 0
	var quote rune
	escaped := false
	for i, ch := range line {
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unexpected closing parenthesis")
			}
		case ',':
			if depth == 0 {
				f = append(f, strings.TrimSpace(line[start:i]))
				start = i + 1
			}
		}
	}
	if quote != 0 || depth != 0 {
		return nil, fmt.Errorf("unterminated quoted field or logical rule")
	}
	return append(f, strings.TrimSpace(line[start:])), nil
}
func unquoteRuleValue(s string) string {
	if len(s) >= 2 && s[0] == s[len(s)-1] && (s[0] == '\'' || s[0] == '"') {
		return s[1 : len(s)-1]
	}
	return s
}
func unwrapRule(s string) (string, error) {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return "", fmt.Errorf("expected parenthesized subrule")
	}
	return s[1 : len(s)-1], nil
}
func compileRule(line string) (routeRule, error) {
	parts, err := ruleFields(line)
	if err != nil {
		return routeRule{}, err
	}
	if len(parts) >= 2 && parts[0] == "MATCH" {
		r := routeRule{kind: "MATCH", label: "Match", policy: unquoteRuleValue(parts[1])}
		for _, flag := range parts[2:] {
			if flag != "dns-failed" {
				return r, fmt.Errorf("invalid final rule flag %q", flag)
			}
			r.dnsFailed = true
		}
		return r, nil
	}
	if len(parts) < 3 {
		return routeRule{}, fmt.Errorf("incomplete rule")
	}
	predicate := []string{parts[0], parts[1]}
	predicate = append(predicate, parts[3:]...)
	r, err := compilePredicate(predicate, 0)
	r.policy = unquoteRuleValue(parts[2])
	return r, err
}

var ruleLabels = map[string]string{
	"USER-AGENT": "UserAgent", "URL-REGEX": "URLRegex",
	"SCRIPT": "Script",
	"DOMAIN": "Domain", "DOMAIN-SUFFIX": "DomainSuffix", "DOMAIN-KEYWORD": "DomainKeyword", "DOMAIN-WILDCARD": "DomainWildcard", "DOMAIN-REGEX": "DomainRegex",
	"IP-CIDR": "IPCIDR", "IP-CIDR6": "IPCIDR", "SRC-IP-CIDR": "SrcIPCIDR", "GEOIP": "GeoIP", "IP-ASN": "IPASN", "SUBNET": "Subnet",
	"SRC-PORT": "SrcPort", "DST-PORT": "DstPort",
	"IN-PORT": "InPort", "PROCESS-NAME": "Process", "HOSTNAME-TYPE": "HostnameType", "PROTOCOL": "Protocol", "AND": "AND", "OR": "OR", "NOT": "NOT",
	"RULE-SET": "RuleSet", "DOMAIN-SET": "DomainSet",
}

func compilePredicate(parts []string, depth int) (routeRule, error) {
	if len(parts) < 2 || parts[1] == "" {
		return routeRule{}, fmt.Errorf("incomplete condition")
	}
	r := routeRule{kind: parts[0], value: unquoteRuleValue(parts[1]), updateSeconds: 86400}
	switch r.kind {
	case "DEST-PORT":
		r.kind = "DST-PORT"
	case "SRC-IP":
		r.kind = "SRC-IP-CIDR"
	}
	r.label = ruleLabels[r.kind]
	if r.label == "" {
		return r, fmt.Errorf("unsupported condition %s", r.kind)
	}
	for _, flag := range parts[2:] {
		switch {
		case flag == "requires-resolve" && r.kind == "SCRIPT":
			r.requiresResolve = true
		case flag == "no-resolve" && (r.kind == "IP-CIDR" || r.kind == "IP-CIDR6" || r.kind == "GEOIP" || r.kind == "IP-ASN" || r.kind == "RULE-SET" || r.kind == "DOMAIN-SET"):
			r.noResolve = true
		case flag == "extended-matching":
			switch r.kind {
			case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "RULE-SET", "DOMAIN-SET":
				r.extended = true
			}
		case flag == "pre-matching" || flag == "dns-failed":
			// Accepted Surge rule modifiers.
		case strings.HasPrefix(flag, "update-interval=") && (r.kind == "RULE-SET" || r.kind == "DOMAIN-SET"):
			arg := strings.TrimPrefix(flag, "update-interval=")
			n, err := strconv.ParseInt(arg, 10, 32)
			if err != nil {
				return r, fmt.Errorf("invalid update interval")
			}
			r.updateSeconds = n
		default:
			return r, fmt.Errorf("invalid rule flag %q", flag)
		}
	}
	switch r.kind {
	case "AND", "OR", "NOT":
		if depth >= 10 {
			return r, fmt.Errorf("logical rules may only nest 10 levels")
		}
		expression, err := unwrapRule(r.value)
		if err != nil {
			return r, err
		}
		children, err := ruleFields(expression)
		if err != nil {
			return r, err
		}
		if len(children) == 0 || (r.kind == "NOT" && len(children) != 1) {
			return r, fmt.Errorf("invalid number of subrules for %s", r.kind)
		}
		for _, child := range children {
			text, err := unwrapRule(child)
			if err != nil {
				return r, err
			}
			fields, err := ruleFields(text)
			if err != nil {
				return r, err
			}
			compiled, err := compilePredicate(fields, depth+1)
			if err != nil {
				return r, err
			}
			r.children = append(r.children, compiled)
		}
	case "USER-AGENT", "URL-REGEX", "DOMAIN-REGEX":
		pattern := r.value
		if r.kind == "USER-AGENT" {
			pattern = "^" + strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(pattern)) + "$"
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return r, err
		}
		r.expression = re
	case "IP-ASN":
		// ASN zero is reserved and represents an empty database result.
		if strings.EqualFold(r.value, "UNKNOWN") {
			break
		}
		number, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(r.value), "AS"), 10, 32)
		if err != nil || number == 0 {
			return r, fmt.Errorf("invalid ASN %q", r.value)
		}
		r.asn = uint32(number)
	case "GEOIP":
		r.normalized = strings.ToUpper(r.value)
	case "DOMAIN", "DOMAIN-KEYWORD":
		r.normalized = normalizedHost(r.value)
	case "DOMAIN-SUFFIX":
		r.normalized = normalizedHost(strings.TrimPrefix(r.value, "."))
	case "DOMAIN-WILDCARD":
		r.normalized = normalizedHost(r.value)
		if _, err := path.Match(r.normalized, ""); err != nil {
			return r, fmt.Errorf("invalid wildcard pattern")
		}
	case "SUBNET":
		if prefix, err := netip.ParsePrefix(r.value); err == nil {
			r.prefix = prefix.Masked()
		}
	case "HOSTNAME-TYPE":
		if !slices.Contains([]string{"DOMAIN", "SIMPLE", "IPv4", "IPv6"}, r.value) {
			return r, fmt.Errorf("invalid hostname type %q", r.value)
		}
	case "PROTOCOL":
		if !slices.Contains([]string{"HTTP", "HTTPS", "TCP", "UDP", "QUIC", "STUN"}, r.value) {
			return r, fmt.Errorf("unsupported protocol match %q", r.value)
		}
	case "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR":
		value := r.value
		if r.kind == "SRC-IP-CIDR" && !strings.Contains(value, "/") {
			if ip, err := netip.ParseAddr(value); err == nil {
				value = netip.PrefixFrom(ip, ip.BitLen()).String()
			}
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || (r.kind == "IP-CIDR6" && !prefix.Addr().Is6()) {
			return r, fmt.Errorf("invalid CIDR %s", r.value)
		}
		r.prefix = prefix.Masked()
	case "SRC-PORT", "DST-PORT", "IN-PORT":
		first, last, err := portRange(r.value)
		if err != nil {
			return r, err
		}
		r.firstPort = first
		r.lastPort = last
	}
	return r, nil
}

func (r routeRule) usesExtendedHost() bool {
	return r.extended || slices.ContainsFunc(r.children, routeRule.usesExtendedHost)
}
func portRange(s string) (int, int, error) {
	for _, operator := range []string{"<=", ">=", "<", ">"} {
		if rest, ok := strings.CutPrefix(s, operator); ok {
			n, err := strconv.Atoi(rest)
			if err != nil || n < 0 || n > 65535 {
				return 0, 0, fmt.Errorf("invalid port %q", s)
			}
			switch operator {
			case "<":
				return 1, n - 1, nil
			case "<=":
				return 1, n, nil
			case ">":
				return n + 1, 65535, nil
			case ">=":
				return n, 65535, nil
			}
		}
	}
	start, end, found := strings.Cut(s, "-")
	if !found {
		end = start
	}
	first, e1 := strconv.Atoi(start)
	last, e2 := strconv.Atoi(end)
	if e1 != nil || e2 != nil || first < 1 || last > 65535 || last < first {
		return 0, 0, fmt.Errorf("invalid port %q", s)
	}
	return first, last, nil
}
