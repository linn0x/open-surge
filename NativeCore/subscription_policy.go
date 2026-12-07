package main

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/http/httpguts"
)

func readSubscriptionPolicy(f *subscriptionFields, format string) (PolicyConfig, error) {
	p := PolicyConfig{Server: f.text("server"), Port: f.number("port", "server_port")}
	kind := strings.ToLower(f.text("type"))
	if format == "sip008" {
		kind = "ss"
		delete(f.data, "id")
	}
	switch kind {
	case "shadowsocks":
		kind = "ss"
	case "socks":
		kind = "socks5"
	case "hy2":
		kind = "hysteria2"
	case "https":
		kind = "http"
		p.TLS = true
	case "socks5-tls":
		kind = "socks5"
		p.TLS = true
	case "tuic-v5":
		kind = "tuic"
	}
	p.Type = kind
	if kind == "hysteria2" {
		if err := readSubscriptionHopping(f, &p, format); err != nil {
			return p, err
		}
	}
	switch kind {
	case "ss", "socks5", "http", "trojan", "vmess", "vless", "snell", "ssh", "anytls", "hysteria2", "tuic":
	default:
		return p, fmt.Errorf("unsupported outbound type %q", kind)
	}
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(p.Server, "["), "]")); err == nil {
		p.Server = addr.String()
	}
	if p.Server == "" || strings.ContainsAny(p.Server, " \r\n\t/") || p.Port < 1 || p.Port > 65535 {
		return p, errors.New("invalid proxy host or port")
	}
	if format == "sing-box" {
		if err := singBoxSubscriptionTLS(f, &p); err != nil {
			return p, err
		}
	} else {
		_, explicitTLS := f.data["tls"]
		enabled := f.flag("tls")
		if explicitTLS && !enabled && slices.Contains([]string{"trojan", "hysteria2", "tuic", "anytls"}, kind) {
			return p, errors.New("the requested plaintext transport is unavailable for this protocol")
		}
		p.TLS = p.TLS || enabled
		if _, ok := f.data["sni"]; ok {
			p.SNI = f.text("sni")
		} else {
			p.SNI = f.text("servername")
		}
		p.SkipCertVerify = f.flag("skip-cert-verify")
		p.ALPN = f.list("alpn")
		p.ClientFingerprint = f.text("client-fingerprint")
		p.TLSPin = f.text("fingerprint", "tls-cert-sha256")
		if _, present := f.data["reality-opts"]; present {
			if err := subscriptionReality(f.child("reality-opts"), &p); err != nil {
				return p, err
			}
		}
	}
	if p.TLS && slices.Contains([]string{"ss", "ssh", "snell"}, kind) {
		return p, errors.New("unsupported TLS transport for this protocol")
	}
	if !p.TLS && slices.Contains([]string{"http", "socks5", "vmess", "vless", "ss", "ssh", "snell"}, kind) && (p.SNI != "" || p.SkipCertVerify || len(p.ALPN) > 0) {
		return p, errors.New("TLS options on a node without TLS")
	}
	p.UDP = f.flag("udp")
	p.TFO = f.flag("tfo", "tcp_fast_open")
	if format == "sip008" || format == "sing-box" {
		p.UDP = kind == "ss" || kind == "socks5"
	}
	// A disabled extension is common in generated configurations.
	for _, k := range []string{"smux", "multiplex", "utls", "reality", "ech-opts"} {
		if m, ok := f.data[k].(map[string]any); ok && strings.EqualFold(fmt.Sprint(m["enabled"]), "false") {
			delete(f.data, k)
		}
	}
	for _, k := range []string{"mptcp", "tcp_multi_path", "udp-over-tcp", "udp_over_tcp", "packet-addr", "xudp", "ipflow", "ip6flow", "disable-sni", "reduce-rtt", "udp_over_stream", "zero_rtt_handshake"} {
		if v, ok := f.data[k]; ok && (strings.EqualFold(fmt.Sprint(v), "false") || fmt.Sprint(v) == "0") {
			delete(f.data, k)
		}
	}
	if format == "clash" {
		switch f.text("ip-version") {
		case "":
		case "dual":
			p.IPVersion = "dual"
		case "ipv4":
			p.IPVersion = "v4-only"
		case "ipv6":
			p.IPVersion = "v6-only"
		case "ipv4-prefer":
			p.IPVersion = "prefer-v4"
		case "ipv6-prefer":
			p.IPVersion = "prefer-v6"
		default:
			return p, errors.New("invalid Mihomo ip-version")
		}
	} else if f.data["ip-version"] == "dual" {
		delete(f.data, "ip-version")
	}
	if format == "sing-box" {
		// Older subscription exports spell the default list as a single string.
		if raw, ok := f.data["network"].(string); ok && raw == "tcp,udp" {
			delete(f.data, "network")
		}
		var tcp, udp bool
		for _, network := range f.list("network") {
			switch network {
			case "tcp":
				tcp = true
			case "udp":
				udp = true
			default:
				return p, errors.New("unsupported outbound network restriction")
			}
		}
		if udp && !tcp {
			return p, errors.New("UDP-only restriction cannot be represented")
		}
		if tcp && !udp {
			if kind != "ss" && kind != "socks5" && kind != "http" && kind != "ssh" {
				return p, errors.New("TCP-only restriction cannot be represented for this protocol")
			}
			p.UDP = false
		}
	}
	if err := subscriptionTransport(f, &p, format); err != nil {
		return p, err
	}
	switch kind {
	case "http", "socks5", "ssh":
		p.Username = f.text("username", "user")
		p.Password = f.text("password")
		if kind == "socks5" {
			if version := f.text("version"); version != "" && version != "5" {
				return p, errors.New("only SOCKS5 is supported")
			}
		}
		if kind == "ssh" {
			pins := f.list("host_key")
			if len(pins) > 1 {
				return p, errors.New("multiple SSH host keys cannot be represented in a proxy row")
			}
			if len(pins) > 0 {
				p.ServerFingerprint = pins[0]
			}
		}
	case "ss":
		p.Cipher = f.text("cipher", "method")
		p.Password = f.text("password")
		if p.Password == "" {
			return p, errors.New("missing Shadowsocks password")
		}
	case "vmess", "vless":
		p.UUID = f.text("uuid")
		if kind == "vmess" {
			p.Cipher = f.text("cipher", "security")
			if p.Cipher == "" {
				p.Cipher = "auto"
			}
			p.AlterID = f.number("alterId", "alter_id", "alter-id")
			if p.AlterID > 2147483647 {
				return p, errors.New("invalid VMess alter ID")
			}
			if _, present := f.data["vmess-aead"]; present {
				aead, err := subscriptionBool(f.text("vmess-aead"))
				if err != nil {
					return p, errors.New("invalid vmess-aead")
				}
				p.VMessAEAD = &aead
			}
		} else {
			p.Flow = f.text("flow")
			if v := f.text("encryption"); v != "" && v != "none" {
				return p, errors.New("unsupported VLESS encryption")
			}
		}
	case "snell":
		p.PSK = f.text("psk")
		p.Version = f.number("version")
		p.SnellMode = f.text("mode")
		obfs := f.child("obfs-opts")
		p.Obfs = obfs.text("mode")
		p.ObfsHost = obfs.text("host")
		if e := obfs.finish(); e != nil {
			return p, e
		}
	case "trojan", "anytls":
		p.Password = f.text("password")
	case "tuic":
		p.Token = f.text("token")
		p.UUID = f.text("uuid")
		p.Password = f.text("password")
		if p.Token == "" {
			// These are the effective defaults of the bundled TUIC v5 client.
			for k, want := range map[string]string{"congestion-controller": "cubic", "congestion_control": "cubic", "udp-relay-mode": "native", "udp_relay_mode": "native", "heartbeat": "10s", "heartbeat-interval": "10000"} {
				if fmt.Sprint(f.data[k]) == want {
					delete(f.data, k)
				}
			}
		}
		if p.Token != "" && (p.UUID != "" || p.Password != "") {
			return p, errors.New("conflicting TUIC v4 and v5 credentials")
		}
	case "hysteria2":
		p.Password = f.text("password")
		for _, b := range []struct {
			keys []string
			out  *string
		}{{[]string{"up", "up_mbps"}, &p.Up}, {[]string{"down", "down_mbps"}, &p.Down}} {
			value := strings.TrimSpace(f.text(b.keys...))
			if value == "" || value == "0" {
				continue
			}
			value = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(value), "mbps"))
			n, err := strconv.Atoi(value)
			if err != nil || n <= 0 {
				return p, errors.New("only positive whole Mbps bandwidths can be represented")
			}
			*b.out = strconv.Itoa(n) + " Mbps"
		}
	}
	if p.RealityPublicKey != "" && p.Type != "vless" {
		return p, errors.New("REALITY requires VLESS")
	}
	if p.Flow != "" && (p.Transport != "" && p.Transport != "tcp" || p.WS) {
		return p, errors.New("VLESS Vision requires a TCP transport")
	}
	return p, nil
}

func readSubscriptionHopping(f *subscriptionFields, p *PolicyConfig, format string) error {
	if format == "sing-box" {
		ports := f.list("server_ports")
		for i, port := range ports {
			if port == "" || strings.ContainsAny(port, ";,/-") {
				return errors.New("invalid sing-box server_ports entry")
			}
			first, last, isRange := strings.Cut(port, ":")
			if isRange {
				if last == "" {
					last = "65535"
				}
				if first == last {
					ports[i] = first
				} else {
					ports[i] = first + "-" + last
				}
			}
		}
		p.PortHopping = strings.Join(ports, ";")
		seconds := func(key string) int {
			value := f.text(key)
			if value == "" {
				return 0
			}
			d, err := time.ParseDuration(value)
			if err != nil || d < 0 || d%time.Second != 0 {
				f.bad(key)
				return 0
			}
			return int(d / time.Second)
		}
		p.PortHoppingInterval = seconds("hop_interval")
		intervalMax := seconds("hop_interval_max")
		if intervalMax != 0 && intervalMax != p.PortHoppingInterval && !(p.PortHoppingInterval == 0 && intervalMax == 30) {
			return errors.New("a randomized port hopping interval cannot be represented")
		}
	} else {
		p.PortHopping = strings.ReplaceAll(strings.ReplaceAll(f.text("ports"), ",", ";"), "/", ";")
		p.PortHoppingInterval = f.number("hop-interval")
	}
	if p.Port == 0 && p.PortHopping != "" {
		// Surge requires a positional port even when its hopping list takes precedence.
		first, _, _ := strings.Cut(p.PortHopping, ";")
		low, _, _ := strings.Cut(first, "-")
		p.Port, _ = strconv.Atoi(strings.TrimSpace(low))
	}
	return f.err
}

func singBoxSubscriptionTLS(f *subscriptionFields, p *PolicyConfig) error {
	tls := f.child("tls")
	p.TLS = tls.flag("enabled")
	if !p.TLS && slices.Contains([]string{"trojan", "anytls", "hysteria2", "tuic"}, p.Type) {
		return errors.New("only the TLS variant of this protocol is supported")
	}
	p.SNI = tls.text("server_name")
	p.SkipCertVerify = tls.flag("insecure")
	p.ALPN = tls.list("alpn")
	reality := tls.child("reality")
	if reality.flag("enabled") {
		if err := subscriptionReality(reality, p); err != nil {
			return err
		}
	} else if reality.err != nil {
		return reality.err
	}
	utls := tls.child("utls")
	if utls.flag("enabled") {
		p.ClientFingerprint = utls.text("fingerprint")
		if p.ClientFingerprint == "" {
			p.ClientFingerprint = "chrome"
		}
		if err := utls.finish(); err != nil {
			return err
		}
	} else if utls.err != nil {
		return utls.err
	}
	if m, ok := tls.data["ech"].(map[string]any); ok && strings.EqualFold(fmt.Sprint(m["enabled"]), "false") {
		delete(tls.data, "ech")
	}
	if !tls.flag("disable_sni") {
		return tls.finish()
	}
	return errors.New("disabling SNI is not supported")
}

func subscriptionReality(options *subscriptionFields, p *PolicyConfig) error {
	p.RealityPublicKey = options.text("public-key", "public_key")
	p.RealityShortID = options.text("short-id", "short_id")
	p.RealitySpiderX = options.text("spider-x", "spider_x")
	if p.RealityPublicKey == "" {
		return errors.New("REALITY requires a public key")
	}
	if !p.TLS {
		return errors.New("REALITY requires TLS")
	}
	return options.finish()
}

func subscriptionTransport(f *subscriptionFields, p *PolicyConfig, format string) error {
	var network string
	var options *subscriptionFields
	if format == "sing-box" {
		options = f.child("transport")
		network = options.text("type")
	} else {
		network = f.text("network")
		switch network {
		case "grpc":
			options = f.child("grpc-opts")
		case "xhttp", "splithttp":
			options = f.child("xhttp-opts", "splithttp-opts")
		case "httpupgrade":
			options = f.child("httpupgrade-opts")
		default:
			options = f.child("ws-opts")
		}
	}
	if (network == "ws" || network == "websocket") && format != "sing-box" && options.flag("v2ray-http-upgrade") {
		network = "httpupgrade"
		if options.flag("v2ray-http-upgrade-fast-open") {
			return errors.New("HTTPUpgrade fast-open is not supported")
		}
	}
	switch network {
	case "", "tcp", "raw":
		return options.finish()
	case "grpc":
		p.Transport = "grpc"
		p.GRPCServiceName = options.text("grpc-service-name", "service_name")
		p.GRPCAuthority = options.text("grpc-authority", "authority")
		p.GRPCMultiMode = options.flag("grpc-multi-mode", "multi_mode")
		return options.finish()
	case "xhttp", "splithttp", "httpupgrade":
		if network == "splithttp" {
			network = "xhttp"
		}
		p.Transport = network
		p.HTTPTransportHost = options.text("host")
		p.HTTPTransportPath = options.text("path")
		p.XHTTPMode = options.text("mode")
		for _, option := range []string{"downloadSettings", "download-settings", "download_settings"} {
			if _, ok := options.data[option]; ok {
				return fmt.Errorf("unsupported %s option %s", network, option)
			}
		}
		if _, present := options.data["extra"]; present {
			if network != "xhttp" {
				return errors.New("XHTTP extra requires XHTTP transport")
			}
			extra := options.child("extra")
			if _, hasOuterHeaders := options.data["headers"]; hasOuterHeaders {
				return errors.New("XHTTP extra overrides outer headers")
			}
			for key := range extra.data {
				if key != "headers" {
					return fmt.Errorf("unsupported XHTTP extra option %s", key)
				}
			}
			if raw, ok := extra.data["headers"]; ok {
				options.data["headers"] = raw
			}
		}
		headers, err := subscriptionHTTPHeaders(options)
		if err != nil {
			return err
		}
		for key, value := range headers {
			if strings.EqualFold(key, "Host") {
				if network == "xhttp" {
					return errors.New("XHTTP requires a separate host field")
				}
				if p.HTTPTransportHost != "" && p.HTTPTransportHost != value {
					return errors.New("conflicting HTTP transport host and Host header")
				}
				p.HTTPTransportHost = value
				delete(headers, key)
			}
		}
		p.HTTPTransportHeaders = headers
		return options.finish()
	case "ws", "websocket":
		if !slices.Contains([]string{"vmess", "vless", "trojan"}, p.Type) {
			return errors.New("unsupported WebSocket transport for this protocol")
		}
	default:
		return fmt.Errorf("unsupported %s transport", network)
	}
	p.WS = true
	p.WSPath = options.text("path")
	headers, err := subscriptionHTTPHeaders(options)
	if err != nil {
		return err
	}
	p.WSHeaders = headers
	return options.finish()
}

func subscriptionHTTPHeaders(options *subscriptionFields) (map[string]string, error) {
	headers := options.child("headers")
	result := make(map[string]string)
	seen := make(map[string]bool)
	for key := range headers.data {
		name := strings.ToLower(key)
		if seen[name] || !httpguts.ValidHeaderFieldName(key) || strings.Contains(key, "|") {
			return nil, errors.New("invalid or duplicate HTTP header name")
		}
		seen[name] = true
		values := headers.list(key)
		if len(values) != 1 || strings.Contains(values[0], "|") || strings.TrimSpace(values[0]) != values[0] || !httpguts.ValidHeaderFieldValue(values[0]) {
			return nil, errors.New("unsupported HTTP header value")
		}
		result[key] = values[0]
	}
	return result, headers.finish()
}

func subscriptionLine(p PolicyConfig) (string, error) {
	kind := p.Type
	if p.TLS {
		switch kind {
		case "http":
			kind = "https"
		case "socks5":
			kind = "socks5-tls"
		}
	}
	if kind == "tuic" && p.Token == "" {
		kind = "tuic-v5"
	}
	fields := []string{kind, p.Server, strconv.Itoa(p.Port)}
	add := func(key, value string) {
		if value != "" {
			fields = append(fields, key+"="+value)
		}
	}
	add("username", p.Username)
	add("password", p.Password)
	add("sni", p.SNI)
	add("ip-version", p.IPVersion)
	if p.TFO {
		add("tfo", "true")
	}
	switch p.Transport {
	case "xhttp":
		add("xhttp", "true")
		add("xhttp-path", p.HTTPTransportPath)
		add("xhttp-host", p.HTTPTransportHost)
		add("xhttp-mode", p.XHTTPMode)
		add("xhttp-headers", subscriptionHeaderLine(p.HTTPTransportHeaders))
	case "httpupgrade":
		add("ws", "true")
		add("ws-http-upgrade", "true")
		add("ws-path", p.HTTPTransportPath)
		headers := maps.Clone(p.HTTPTransportHeaders)
		if p.HTTPTransportHost != "" {
			if headers == nil {
				headers = map[string]string{}
			}
			headers["Host"] = p.HTTPTransportHost
		}
		add("ws-headers", subscriptionHeaderLine(headers))
	default:
		add("transport", p.Transport)
	}
	add("grpc-service-name", p.GRPCServiceName)
	add("grpc-authority", p.GRPCAuthority)
	if p.GRPCMultiMode {
		add("grpc-multi-mode", "true")
	}
	add("client-fingerprint", p.ClientFingerprint)
	add("tls-cert-sha256", p.TLSPin)
	add("reality-public-key", p.RealityPublicKey)
	add("reality-short-id", p.RealityShortID)
	add("reality-spider-x", p.RealitySpiderX)
	if p.SkipCertVerify {
		add("skip-cert-verify", "true")
	}
	if p.UDP {
		add("udp-relay", "true")
	}
	for _, v := range p.ALPN {
		if v == "" || strings.Contains(v, "|") {
			return "", errors.New("unsupported ALPN entry")
		}
	}
	add("alpn", strings.Join(p.ALPN, "|"))
	switch kind {
	case "ss":
		add("encrypt-method", p.Cipher)
	case "vmess", "vless":
		add("username", p.UUID)
		if p.TLS {
			add("tls", "true")
		}
		add("vless-flow", p.Flow)
		if kind == "vmess" {
			aead := p.AlterID == 0
			if p.VMessAEAD != nil {
				aead = *p.VMessAEAD
			}
			add("vmess-aead", strconv.FormatBool(aead))
		}
		if p.AlterID != 0 {
			add("vmess-alter-id", strconv.Itoa(p.AlterID))
		}
		if p.Cipher != "" && p.Cipher != "auto" {
			add("vmess-security", p.Cipher)
		}
	case "tuic":
		add("token", p.Token)
	case "tuic-v5":
		add("uuid", p.UUID)
	case "hysteria2":
		add("upload-bandwidth", strings.TrimSuffix(p.Up, " Mbps"))
		add("download-bandwidth", strings.TrimSuffix(p.Down, " Mbps"))
		add("port-hopping", p.PortHopping)
		if p.PortHoppingInterval != 0 {
			add("port-hopping-interval", strconv.Itoa(p.PortHoppingInterval))
		}
	case "ssh":
		add("server-fingerprint", p.ServerFingerprint)
	case "snell":
		add("psk", p.PSK)
		if p.Version != 0 {
			add("version", strconv.Itoa(p.Version))
		}
		add("mode", p.SnellMode)
		add("obfs", p.Obfs)
		add("obfs-host", p.ObfsHost)
	}
	if p.WS {
		add("ws", "true")
		add("ws-path", p.WSPath)
		add("ws-headers", subscriptionHeaderLine(p.WSHeaders))
	}
	for i, field := range fields {
		if strings.ContainsAny(field, "\"\u2028\u2029") || strings.IndexFunc(field, unicode.IsControl) >= 0 {
			return "", errors.New("a node parameter contains a quote or control character that cannot be represented in a Surge row")
		}
		key, value, option := strings.Cut(field, "=")
		if i < 3 {
			value = field
			option = false
		}
		if strings.Contains(value, ",") || strings.Contains(value, " #") || strings.Contains(value, " ;") || strings.Contains(value, " //") || strings.TrimSpace(value) != value {
			if !option || strings.HasSuffix(value, "\\") {
				return "", errors.New("a node parameter cannot be represented in a Surge row")
			}
			fields[i] = key + "=\"" + value + "\""
		}
	}
	return p.Name + " = " + strings.Join(fields, ", "), nil
}

func subscriptionHeaderLine(fields map[string]string) string {
	var headers []string
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		headers = append(headers, key+":"+fields[key])
	}
	return strings.Join(headers, "|")
}
