package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/gofrs/uuid/v5"
	"golang.org/x/net/http/httpguts"
)

// Include dangling advanced parameters here so validation never silently falls
// back to a simpler outbound when a profile omits its transport/security mode.
func usesXray(p PolicyConfig) bool {
	return p.Transport != "" && p.Transport != "tcp" || p.GRPCServiceName != "" || p.GRPCAuthority != "" || p.GRPCMultiMode ||
		p.HTTPTransportPath != "" || p.HTTPTransportHost != "" || len(p.HTTPTransportHeaders) > 0 || p.XHTTPMode != "" ||
		p.RealityPublicKey != "" || p.RealityShortID != "" || p.RealitySpiderX != "" || p.ClientFingerprint != "" || p.TLSPin != "" || p.Flow != ""
}

func xrayOutbound(p PolicyConfig, carrierTag string) (map[string]any, error) {
	if p.Server == "" || strings.ContainsAny(p.Server, " /\t\r\n") || p.Port <= 0 || p.Port > 65535 {
		return nil, errors.New("invalid proxy endpoint")
	}
	settings := map[string]any{"address": p.Server, "port": p.Port}
	switch p.Type {
	case "vless", "vmess":
		// Xray accepts a UUID or a custom ID shorter than 30 bytes.
		if p.UUID == "" {
			return nil, errors.New("missing user ID")
		}
		if _, err := uuid.FromString(p.UUID); err != nil && len(p.UUID) > 30 {
			return nil, errors.New("invalid user ID")
		}
		settings["id"] = p.UUID
		if p.Type == "vmess" {
			if p.AlterID != 0 || p.VMessAEAD != nil && !*p.VMessAEAD {
				return nil, errors.New("Xray VMess transports require AEAD authentication and alter ID 0")
			}
			cipher := p.Cipher
			if cipher == "" {
				cipher = "auto"
			}
			if !slices.Contains([]string{"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}, cipher) {
				return nil, errors.New("unsupported cipher for Xray VMess")
			}
			settings["security"] = cipher
		} else {
			settings["encryption"] = "none"
			if p.Flow != "" {
				settings["flow"] = p.Flow
			}
		}
	case "trojan":
		if p.Password == "" {
			return nil, errors.New("Trojan requires a password")
		}
		settings["password"] = p.Password
	default:
		return nil, errors.New("this Xray transport requires VLESS, VMess or Trojan")
	}
	network := p.Transport
	if network == "" {
		network = "tcp"
	}
	stream := map[string]any{"network": network}
	if p.WS && network != "tcp" {
		return nil, errors.New("WebSocket is incompatible with the selected transport")
	}
	if network != "grpc" && (p.GRPCServiceName != "" || p.GRPCAuthority != "" || p.GRPCMultiMode) {
		return nil, errors.New("gRPC options require the gRPC transport")
	}
	if network != "xhttp" && network != "httpupgrade" && (p.HTTPTransportHost != "" || p.HTTPTransportPath != "" || len(p.HTTPTransportHeaders) > 0 || p.XHTTPMode != "") {
		return nil, errors.New("HTTP transport options require XHTTP or HTTPUpgrade")
	}
	switch network {
	case "tcp":
	case "xhttp", "httpupgrade":
		settings, err := xrayHTTPSettings(p)
		if err != nil {
			return nil, err
		}
		stream[network+"Settings"] = settings
	case "grpc":
		if strings.IndexFunc(p.GRPCServiceName, unicode.IsControl) >= 0 || strings.ContainsAny(p.GRPCAuthority, "/@?# \t\n\r") {
			return nil, errors.New("invalid gRPC service or authority")
		}
		stream["grpcSettings"] = map[string]any{"serviceName": p.GRPCServiceName, "authority": p.GRPCAuthority, "multiMode": p.GRPCMultiMode}
	default:
		return nil, errors.New("unsupported Xray transport")
	}
	if !p.WS && (p.WSPath != "" || len(p.WSHeaders) > 0) {
		return nil, errors.New("WebSocket parameters require WebSocket transport")
	}
	if p.WS {
		ws := map[string]any{"headers": p.WSHeaders, "path": p.WSPath}
		for k, v := range p.WSHeaders {
			if !httpguts.ValidHeaderFieldName(k) || !httpguts.ValidHeaderFieldValue(v) {
				return nil, errors.New("invalid WebSocket header")
			}
			if strings.EqualFold(k, "Host") {
				ws["host"] = v
			}
		}
		if strings.IndexFunc(p.WSPath, unicode.IsControl) >= 0 {
			return nil, errors.New("invalid WebSocket path")
		}
		stream["network"], stream["wsSettings"] = "ws", ws
	}
	pin, err := xrayCertPin(p.TLSPin)
	if err != nil {
		return nil, err
	}
	if pin != "" && (p.RealityPublicKey != "" || !p.TLS && p.Type != "trojan") {
		return nil, errors.New("certificate pin requires ordinary TLS")
	}
	if p.Flow != "" && (p.Type != "vless" || (!p.TLS && p.RealityPublicKey == "") || p.WS || network != "tcp" || !slices.Contains([]string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"}, p.Flow)) {
		return nil, errors.New("VLESS Vision requires TCP with TLS or REALITY")
	}
	sni := p.SNI
	if sni == "" {
		sni = p.ServerName
	}
	if sni == "" {
		sni = p.Server
	}
	if strings.ContainsAny(sni, " /\t\r\n") {
		return nil, errors.New("invalid TLS server name")
	}
	fp := strings.ToLower(p.ClientFingerprint)
	if fp != "" && !validXrayFingerprint(fp) {
		return nil, errors.New("unsupported TLS client fingerprint")
	}
	switch {
	case p.RealityPublicKey != "":
		if p.Type != "vless" || p.WS || network == "httpupgrade" || p.SkipCertVerify || len(p.ALPN) > 0 {
			return nil, errors.New("REALITY requires VLESS over TCP, XHTTP or gRPC with its own authentication and ALPN")
		}
		key, err := xrayRealityKey(p.RealityPublicKey)
		if err != nil {
			return nil, err
		}
		if _, err := hex.DecodeString(p.RealityShortID); err != nil || len(p.RealityShortID) > 16 {
			return nil, errors.New("invalid REALITY short ID")
		}
		path := p.RealitySpiderX
		if path == "" {
			path = "/"
		}
		u, err := url.ParseRequestURI(path)
		if err != nil || !strings.HasPrefix(path, "/") || u.IsAbs() {
			return nil, errors.New("invalid REALITY spider path")
		}
		if net.ParseIP(sni) != nil {
			return nil, errors.New("REALITY requires a DNS server name")
		}
		if fp == "" {
			fp = "chrome"
		}
		stream["security"], stream["realitySettings"] = "reality", map[string]any{"serverName": sni, "fingerprint": fp, "publicKey": key, "shortId": p.RealityShortID, "spiderX": path}
	case p.RealityShortID != "" || p.RealitySpiderX != "":
		return nil, errors.New("REALITY options require a public key")
	case p.TLS || p.Type == "trojan":
		// Xray 26.3.27 rejects allowInsecure after 2026-06-01.
		if p.SkipCertVerify && pin == "" {
			return nil, errors.New("the bundled Xray TLS transport requires certificate verification")
		}
		tls := map[string]any{"serverName": sni}
		if pin != "" {
			tls["pinnedPeerCertSha256"] = pin
		}
		if fp != "" {
			tls["fingerprint"] = fp
		}
		if len(p.ALPN) > 0 {
			if network == "grpc" && !slices.Contains(p.ALPN, "h2") || (p.WS || network == "httpupgrade") && !slices.Contains(p.ALPN, "http/1.1") {
				return nil, errors.New("TLS ALPN is incompatible with the selected transport")
			}
			tls["alpn"] = p.ALPN
		}
		stream["security"], stream["tlsSettings"] = "tls", tls
	default:
		if fp != "" || p.SkipCertVerify || p.SNI != "" || p.ServerName != "" || len(p.ALPN) > 0 {
			return nil, errors.New("TLS parameters require TLS")
		}
		stream["security"] = "none"
	}
	if carrierTag != "" {
		stream["sockopt"] = map[string]any{"dialerProxy": carrierTag}
	}
	return map[string]any{"tag": "proxy", "protocol": p.Type, "settings": settings, "streamSettings": stream}, nil
}

func xrayHTTPSettings(p PolicyConfig) (map[string]any, error) {
	if p.Type != "vless" {
		return nil, errors.New("XHTTP and HTTPUpgrade require VLESS")
	}
	if p.HTTPTransportHost != "" && (!httpguts.ValidHostHeader(p.HTTPTransportHost) || strings.ContainsAny(p.HTTPTransportHost, "/@?# ,")) {
		return nil, errors.New("invalid HTTP transport host")
	}
	if path := p.HTTPTransportPath; path != "" {
		// Both transports add the leading slash when a source supplies a relative path.
		if _, err := url.ParseRequestURI("/" + strings.TrimPrefix(path, "/")); err != nil || strings.ContainsAny(path, " #") {
			return nil, errors.New("invalid HTTP transport path")
		}
	}
	for _, proto := range p.ALPN {
		if proto != "h2" && proto != "http/1.1" {
			return nil, errors.New("XHTTP and HTTPUpgrade support HTTP/1.1 or HTTP/2 ALPN only")
		}
	}
	settings := map[string]any{"host": p.HTTPTransportHost, "path": p.HTTPTransportPath}
	if p.Transport == "xhttp" {
		switch p.XHTTPMode {
		case "", "auto", "packet-up", "stream-up", "stream-one":
			settings["mode"] = p.XHTTPMode
		default:
			return nil, errors.New("unsupported XHTTP mode")
		}
	} else if p.XHTTPMode != "" {
		return nil, errors.New("XHTTP mode requires XHTTP transport")
	}
	seen := make(map[string]bool)
	for k, v := range p.HTTPTransportHeaders {
		name := strings.ToLower(k)
		if seen[name] || !httpguts.ValidHeaderFieldName(k) || !httpguts.ValidHeaderFieldValue(v) {
			return nil, errors.New("invalid or duplicate HTTP transport header")
		}
		seen[name] = true
		switch name {
		case "host", "connection", "upgrade", "content-length", "transfer-encoding":
			return nil, errors.New("reserved HTTP transport header")
		case "content-type":
			if p.Transport == "xhttp" && p.XHTTPMode != "packet-up" && !strings.EqualFold(v, "application/grpc") {
				return nil, errors.New("streaming XHTTP sets the application/grpc Content-Type")
			}
		}
	}
	settings["headers"] = p.HTTPTransportHeaders
	return settings, nil
}

func validXrayFingerprint(fp string) bool {
	switch fp {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized":
		return true
	}
	return false
}

// Xray's pins are SHA-256 over the complete DER certificate. Public-key/SPKI
// digests from other formats cannot be substituted for them.
func xrayCertPin(input string) (string, error) {
	if input == "" {
		return "", nil
	}
	var pins []string
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, ":") {
			octets := strings.Split(part, ":")
			if len(octets) != 32 || slices.ContainsFunc(octets, func(s string) bool { return len(s) != 2 }) {
				return "", errors.New("invalid SHA-256 certificate fingerprint")
			}
			part = strings.Join(octets, "")
		}
		digest, err := hex.DecodeString(part)
		if err != nil || len(digest) != 32 {
			return "", errors.New("expected a SHA-256 certificate fingerprint")
		}
		pins = append(pins, hex.EncodeToString(digest))
	}
	return strings.Join(pins, ","), nil
}

func xrayRealityKey(key string) (string, error) {
	if strings.IndexFunc(key, unicode.IsSpace) >= 0 {
		return "", errors.New("invalid REALITY public key")
	}
	for _, codec := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := codec.Strict().DecodeString(key); err == nil && len(b) == 32 {
			return base64.RawURLEncoding.EncodeToString(b), nil
		}
	}
	return "", errors.New("invalid REALITY public key")
}
