package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

func subscriptionBase64(s string) (string, bool) {
	for _, codec := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		b, err := codec.DecodeString(strings.TrimRight(s, "="))
		if err == nil && len(b) > 0 && utf8.Valid(b) && !strings.ContainsRune(string(b), 0) {
			return string(b), true
		}
	}
	return "", false
}

func unwrapLinkSubscription(input string) string {
	s := strings.TrimSpace(strings.TrimPrefix(input, "\ufeff"))
	compact := strings.Join(strings.Fields(s), "")
	if decoded, ok := subscriptionBase64(compact); ok {
		return strings.TrimSpace(strings.TrimPrefix(decoded, "\ufeff"))
	}
	return s
}

// The per-line diagnostics intentionally omit credentials and subscription URLs.
func decodeLinkSubscription(input string) (nodes []map[string]any, warnings []string, recognized bool) {
	for i, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		var node map[string]any
		var err error
		switch {
		case strings.Contains(line, "://") && !strings.ContainsAny(strings.SplitN(line, "://", 2)[0], " =,\t"):
			recognized = true
			node, err = decodeShareLink(line)
		case isQuantumultNode(line):
			recognized = true
			node, err = decodeQuantumultNode(line)
		default:
			warnings = append(warnings, fmt.Sprintf("Line %d: unrecognized node format.", i+1))
			continue
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Line %d: %s.", i+1, err))
		} else {
			nodes = append(nodes, node)
		}
	}
	return
}

func subscriptionBool(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	}
	return false, errors.New("invalid boolean option")
}

// Shadowrocket puts the VLESS credential and endpoint in a single Base64
// authority. Rewrite only this dialect, then use the common URI validator.
func shadowrocketVLESS(rest string) (string, error) {
	body, fragment, _ := strings.Cut(rest, "#")
	authority, query, _ := strings.Cut(body, "?")
	if strings.Contains(authority, "@") {
		return rest, nil
	}
	decoded, ok := subscriptionBase64(authority)
	if !ok {
		return "", errors.New("invalid Shadowrocket VLESS address")
	}
	login, endpoint, ok := splitLast(decoded, "@")
	id, hasMethod := strings.CutPrefix(login, "none:")
	if !ok || !hasMethod || id == "" {
		return "", errors.New("invalid Shadowrocket VLESS credentials")
	}
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return "", errors.New("invalid Shadowrocket endpoint")
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return "", errors.New("invalid Shadowrocket parameters")
	}
	for _, v := range q {
		if len(v) != 1 {
			return "", errors.New("ambiguous Shadowrocket parameter")
		}
	}
	set := func(key, value string) error {
		if q.Has(key) && q.Get(key) != value {
			return errors.New("conflicting Shadowrocket parameters")
		}
		q.Set(key, value)
		return nil
	}
	if q.Has("xtls") {
		switch q.Get("xtls") {
		case "", "0":
		case "2":
			if err = set("flow", "xtls-rprx-vision"); err != nil {
				return "", err
			}
		default:
			return "", errors.New("unsupported Shadowrocket XTLS mode")
		}
		q.Del("xtls")
	}
	if q.Has("pbk") && q.Has("tls") {
		enabled, e := subscriptionBool(q.Get("tls"))
		if e != nil || !enabled {
			return "", errors.New("Shadowrocket REALITY requires TLS")
		}
		if err = set("security", "reality"); err != nil {
			return "", err
		}
		q.Del("tls")
	}
	if q.Has("obfs") {
		var network string
		switch q.Get("obfs") {
		case "", "none":
			network = "tcp"
		case "grpc":
			network = "grpc"
		case "ws", "websocket":
			network = "ws"
		default:
			return "", errors.New("unsupported Shadowrocket transport")
		}
		if err = set("type", network); err != nil {
			return "", err
		}
		if network == "grpc" && q.Has("path") {
			if err = set("serviceName", q.Get("path")); err != nil {
				return "", err
			}
			q.Del("path")
		}
		q.Del("obfs")
	}
	if q.Has("obfsParam") {
		host := q.Get("obfsParam")
		if strings.HasPrefix(host, "{") {
			var headers map[string]string
			if json.Unmarshal([]byte(host), &headers) != nil || len(headers) != 1 {
				return "", errors.New("unsupported Shadowrocket WebSocket headers")
			}
			for name, value := range headers {
				if !strings.EqualFold(name, "Host") {
					return "", errors.New("unsupported Shadowrocket WebSocket header")
				}
				host = value
			}
		}
		if host != "" {
			if err = set("host", host); err != nil {
				return "", err
			}
		}
		q.Del("obfsParam")
	}
	u := url.URL{Host: endpoint, User: url.User(id), RawQuery: q.Encode()}
	if fragment != "" {
		u.Fragment, err = url.PathUnescape(fragment)
		if err != nil {
			return "", errors.New("invalid node name")
		}
	}
	return strings.TrimPrefix(u.String(), "//"), nil
}

// Hysteria allows a comma-separated port set in the authority, which net/url
// rejects as a nonnumeric port. Leave the remaining URI for the normal parser.
func hysteriaLinkPorts(rest string) (address, ports string) {
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	start := strings.LastIndexByte(authority, '@') + 1
	_, port, err := net.SplitHostPort(authority[start:])
	if err != nil || !strings.ContainsAny(port, ",-") {
		return rest, ""
	}
	lower, _, _ := strings.Cut(port, ",")
	lower, _, _ = strings.Cut(lower, "-")
	return strings.TrimSuffix(authority, port) + lower + rest[end:], port
}

func decodeShareLink(line string) (map[string]any, error) {
	kind, rest, _ := strings.Cut(line, "://")
	kind = strings.ToLower(kind)
	var hopping string
	if kind == "hysteria2" || kind == "hy2" {
		rest, hopping = hysteriaLinkPorts(rest)
	}
	if kind == "vless" {
		var err error
		rest, err = shadowrocketVLESS(rest)
		if err != nil {
			return nil, err
		}
	}
	if kind == "vmess" && !strings.Contains(rest, "@") {
		body, _, _ := strings.Cut(rest, "#")
		if data, ok := subscriptionBase64(body); ok {
			var m map[string]any
			if json.Unmarshal([]byte(data), &m) == nil && m["add"] != nil {
				return decodeVMessObject(m)
			}
		}
	}
	if kind == "ssr" {
		return decodeSSR(rest)
	}
	if kind == "ss" {
		// Legacy links encode method:password@host:port as one base64 string.
		body, suffix, have := strings.Cut(rest, "#")
		if !strings.Contains(body, "@") {
			decoded, ok := subscriptionBase64(body)
			if !ok {
				return nil, errors.New("invalid Shadowsocks link")
			}
			auth, endpoint, ok := splitLast(decoded, "@")
			if !ok {
				return nil, errors.New("missing Shadowsocks endpoint")
			}
			rest = base64.RawURLEncoding.EncodeToString([]byte(auth)) + "@" + endpoint
			if have {
				rest += "#" + suffix
			}
		}
	}
	// Some clients embed standard base64 (with "/" or "+") in the
	// userinfo rather than percent-encoding it as required by SIP002.
	if kind == "ss" {
		if encoded, tail, ok := strings.Cut(rest, "@"); ok && !strings.Contains(encoded, ":") {
			if decoded, ok := subscriptionBase64(encoded); ok {
				rest = base64.RawURLEncoding.EncodeToString([]byte(decoded)) + "@" + tail
			}
		}
	}
	if kind == "socks" || kind == "socks5" {
		body, fragment, hasFragment := strings.Cut(rest, "#")
		if decoded, ok := subscriptionBase64(body); ok {
			rest = decoded
			if hasFragment {
				rest += "#" + fragment
			}
		}
	}
	u, err := url.Parse(kind + "://" + rest)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("invalid node address")
	}
	switch kind {
	case "ss", "vmess", "vless", "trojan", "tuic", "anytls", "snell", "http", "https", "socks", "socks5", "socks5-tls", "hy2", "hysteria2", "ssh":
	default:
		return nil, errors.New("unsupported node protocol")
	}
	port := u.Port()
	if port == "" {
		switch kind {
		case "http":
			port = "80"
		case "https", "trojan", "hy2", "hysteria2", "tuic", "anytls":
			port = "443"
		case "ssh":
			port = "22"
		default:
			return nil, errors.New("missing node port")
		}
	}
	if n, e := strconv.ParseUint(port, 10, 16); e != nil || n == 0 {
		return nil, errors.New("invalid node port")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("unsupported address path")
	}
	name := u.Fragment
	if name == "" {
		name = kind + " " + net.JoinHostPort(u.Hostname(), port)
	}
	n := map[string]any{"type": kind, "name": name, "server": u.Hostname(), "port": port}
	if hopping != "" {
		n["ports"] = hopping
	}
	user := u.User.Username()
	pass, hasPass := u.User.Password()
	switch kind {
	case "ss":
		if !hasPass {
			var ok bool
			var data string
			data, ok = subscriptionBase64(user)
			if ok {
				user, pass, hasPass = strings.Cut(data, ":")
			}
		}
		if !hasPass || user == "" || pass == "" {
			return nil, errors.New("invalid Shadowsocks credentials")
		}
		n["cipher"], n["password"], n["udp"] = user, pass, true
	case "vmess", "vless":
		n["uuid"] = user
		if kind == "vmess" {
			n["cipher"] = "auto"
			n["alterId"] = 0
		}
	case "trojan", "hysteria2", "hy2", "anytls":
		if kind == "hy2" {
			n["type"] = "hysteria2"
		}
		if hasPass {
			user += ":" + pass
		}
		n["password"] = user
	case "tuic":
		n["uuid"], n["password"] = user, pass
	case "snell":
		n["psk"] = user
	case "http", "https", "socks", "socks5", "socks5-tls", "ssh":
		if kind == "https" {
			n["type"], n["tls"] = "http", true
		}
		if kind == "socks" || kind == "socks5-tls" {
			n["type"] = "socks5"
			if kind == "socks5-tls" {
				n["tls"] = true
			}
		}
		if user != "" {
			n["username"] = user
		}
		if hasPass {
			n["password"] = pass
		}
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("invalid link parameters")
	}
	if q.Has("type") && q.Has("network") || q.Has("tls") && q.Has("security") {
		return nil, errors.New("conflicting transport parameters")
	}
	ws := map[string]any{}
	httpOptions := map[string]any{}
	var linkMode *string
	grpc := map[string]any{}
	reality := map[string]any{}
	realityEnabled := false
	canonicalKeys := map[string]bool{}
	for key, values := range q {
		// An alias must not override a transport parameter based on Go's map order.
		canonical := strings.ToLower(key)
		switch canonical {
		case "aead":
			canonical = "vmess-aead"
		case "aid", "alter-id":
			canonical = "alterid"
		case "type":
			canonical = "network"
		case "tls":
			canonical = "security"
		case "peer", "servername":
			canonical = "sni"
		case "insecure", "allowinsecure":
			canonical = "skip-cert-verify"
		case "pinnedpeercertsha256", "tls-cert-sha256":
			canonical = "pcs"
		case "publickey":
			canonical = "pbk"
		case "shortid":
			canonical = "sid"
		case "spiderx":
			canonical = "spx"
		case "service_name":
			canonical = "servicename"
		case "multimode":
			canonical = "mode"
		case "tcp_fast_open":
			canonical = "tfo"
		}
		if canonicalKeys[canonical] {
			return nil, errors.New("conflicting parameters in share link")
		}
		canonicalKeys[canonical] = true
		if len(values) != 1 {
			return nil, errors.New("ambiguous repeated link parameter")
		}
		value := values[0]
		switch strings.ToLower(key) {
		case "remarks", "remark", "name":
			if u.Fragment == "" && value != "" {
				n["name"] = value
			}
		case "group", "groupname": // display metadata
		case "aead", "vmess-aead", "aid", "alterid", "alter-id":
			if kind != "vmess" {
				return nil, errors.New("VMess authentication parameter requires VMess")
			}
			if canonical == "vmess-aead" {
				n["vmess-aead"] = value
			} else {
				n["alterId"] = value
			}
		case "tfo", "tcp_fast_open":
			enabled, err := subscriptionBool(value)
			if err != nil {
				return nil, err
			}
			n["tfo"] = enabled
		case "mport":
			if n["type"] != "hysteria2" || hopping != "" {
				return nil, errors.New("unexpected or conflicting port hopping list")
			}
			n["ports"] = value
		case "mporthopint":
			if n["type"] != "hysteria2" {
				return nil, errors.New("port hopping interval requires Hysteria2")
			}
			n["hop-interval"] = strings.TrimSuffix(value, "s")
		case "type", "network":
			n["network"] = value
		case "security":
			switch strings.ToLower(value) {
			case "none", "":
				n["tls"] = false
			case "tls":
				n["tls"] = true
			case "reality":
				n["tls"] = true
				realityEnabled = true
			default:
				return nil, errors.New("unsupported TLS security mode")
			}
		case "tls":
			b, e := subscriptionBool(value)
			if e != nil {
				return nil, e
			}
			n["tls"] = b
		case "sni", "peer", "servername":
			n["sni"] = value
		case "allowinsecure", "insecure", "skip-cert-verify":
			b, e := subscriptionBool(value)
			if e != nil {
				return nil, e
			}
			n["skip-cert-verify"] = b
		case "udp", "udp-relay":
			b, e := subscriptionBool(value)
			if e != nil {
				return nil, e
			}
			n["udp"] = b
		case "alpn":
			n["alpn"] = strings.Split(value, ",")
		case "path":
			httpOptions["path"] = value
		case "host":
			httpOptions["host"] = value
		case "headers":
			var headers map[string]any
			if err := json.Unmarshal([]byte(value), &headers); err != nil || headers == nil {
				return nil, errors.New("invalid share-link HTTP headers")
			}
			httpOptions["headers"] = headers
		case "extra":
			var extra map[string]any
			if err := json.Unmarshal([]byte(value), &extra); err != nil || extra == nil {
				return nil, errors.New("invalid XHTTP extra JSON")
			}
			httpOptions["extra"] = extra
		case "downloadsettings", "download-settings":
			return nil, errors.New("separate XHTTP download settings are not supported")
		case "flow":
			n["flow"] = value
		case "encryption", "headertype":
			if value != "none" && value != "" {
				return nil, errors.New("unsupported transport encoding")
			}
		case "pcs", "pinnedpeercertsha256", "tls-cert-sha256":
			n["tls-cert-sha256"] = value
		case "fp":
			n["client-fingerprint"] = value
		case "pbk", "publickey":
			reality["public-key"] = strings.ReplaceAll(value, " ", "+")
		case "sid", "shortid":
			reality["short-id"] = value
		case "spx", "spiderx":
			reality["spider-x"] = value
		case "servicename", "service_name":
			grpc["grpc-service-name"] = value
		case "authority":
			grpc["grpc-authority"] = value
		case "mode":
			linkMode = &value
		case "multimode":
			mode, e := subscriptionBool(value)
			if e != nil {
				return nil, e
			}
			grpc["grpc-multi-mode"] = mode
		case "obfs", "obfs-password", "up", "down", "version":
			n[strings.ToLower(key)] = value
		case "plugin":
			parts := strings.Split(value, ";")
			if len(parts) == 0 || (parts[0] != "obfs-local" && parts[0] != "simple-obfs") {
				return nil, errors.New("unsupported Shadowsocks plugin")
			}
			opts := map[string]any{}
			for _, o := range parts[1:] {
				k, v, ok := strings.Cut(o, "=")
				if !ok {
					return nil, errors.New("invalid plugin option")
				}
				switch k {
				case "obfs":
					opts["mode"] = v
				case "obfs-host":
					opts["host"] = v
				default:
					return nil, errors.New("unsupported plugin option")
				}
			}
			n["plugin"], n["plugin-opts"] = "obfs", opts
		default:
			return nil, errors.New("unsupported connection parameter")
		}
	}
	if n["tls"] == false && (kind == "trojan" || kind == "anytls" || kind == "tuic" || kind == "hy2" || kind == "hysteria2") {
		return nil, errors.New("this node requires an unsupported non-TLS transport")
	}
	if realityEnabled {
		n["reality-opts"] = reality
	} else if len(reality) > 0 {
		return nil, errors.New("REALITY parameters require security=reality")
	}
	if linkMode != nil {
		switch n["network"] {
		case "xhttp", "splithttp":
			httpOptions["mode"] = *linkMode
		case "grpc":
			switch strings.ToLower(*linkMode) {
			case "", "gun":
				grpc["grpc-multi-mode"] = false
			case "multi":
				grpc["grpc-multi-mode"] = true
			default:
				return nil, errors.New("unsupported gRPC mode")
			}
		default:
			return nil, errors.New("mode requires XHTTP or gRPC")
		}
	}
	if len(grpc) > 0 {
		if n["network"] != "grpc" {
			return nil, errors.New("gRPC parameters require a gRPC transport")
		}
		n["grpc-opts"] = grpc
	}
	if len(httpOptions) > 0 {
		switch n["network"] {
		case "xhttp", "splithttp":
			n["xhttp-opts"] = httpOptions
		case "httpupgrade":
			n["httpupgrade-opts"] = httpOptions
		case "ws":
			if _, ok := httpOptions["extra"]; ok {
				return nil, errors.New("XHTTP extra requires XHTTP transport")
			}
			if _, ok := httpOptions["headers"]; ok {
				return nil, errors.New("WebSocket URI headers must use the host parameter")
			}
			if path, ok := httpOptions["path"]; ok {
				ws["path"] = path
			}
			if host, ok := httpOptions["host"]; ok {
				ws["headers"] = map[string]any{"Host": host}
			}
			n["ws-opts"] = ws
		default:
			return nil, errors.New("HTTP host, path or headers require a matching transport")
		}
	}
	return n, nil
}

func decodeVMessObject(m map[string]any) (map[string]any, error) {
	value := func(k string) string {
		if v := m[k]; v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	network := value("net")
	if network == "" {
		network = "tcp"
	}
	name := value("ps")
	if name == "" {
		name = "VMess " + value("add")
	}
	cipher := value("scy")
	if cipher == "" {
		cipher = "auto"
	}
	n := map[string]any{"name": name, "type": "vmess", "server": value("add"), "port": value("port"), "uuid": value("id"), "cipher": cipher, "network": network, "alterId": 0}
	if aid := value("aid"); aid != "" {
		n["alterId"] = aid
	}
	for _, fields := range [][2]string{{"vmess-aead", "aead"}, {"tfo", "tcp_fast_open"}} {
		for _, key := range fields {
			if raw, exists := m[key]; exists {
				if _, duplicate := n[fields[0]]; duplicate {
					return nil, fmt.Errorf("multiple aliases for %s in VMess link", fields[0])
				}
				enabled, err := subscriptionBool(fmt.Sprint(raw))
				if err != nil {
					return nil, fmt.Errorf("invalid %s in VMess link", key)
				}
				n[fields[0]] = enabled
			}
		}
	}
	switch value("tls") {
	case "", "none":
	case "tls":
		n["tls"] = true
	default:
		return nil, errors.New("unsupported VMess TLS mode")
	}
	if v := value("sni"); v != "" {
		n["sni"] = v
	}
	if v := value("alpn"); v != "" {
		n["alpn"] = strings.Split(v, ",")
	}
	if v := value("allowInsecure"); v != "" {
		b, e := subscriptionBool(v)
		if e != nil {
			return nil, e
		}
		n["skip-cert-verify"] = b
	}
	if v := value("pcs"); v != "" {
		n["tls-cert-sha256"] = v
	}
	if v := value("pinnedPeerCertSha256"); v != "" {
		if n["tls-cert-sha256"] != nil {
			return nil, errors.New("conflicting certificate pins")
		}
		n["tls-cert-sha256"] = v
	}
	if v := value("fp"); v != "" {
		n["client-fingerprint"] = v
	}
	if network == "grpc" {
		mode := value("type")
		switch mode {
		case "", "none", "gun", "multi":
		default:
			return nil, errors.New("unsupported VMess gRPC mode")
		}
		service := value("serviceName")
		if service == "" {
			service = value("path")
		}
		authority := value("authority")
		if authority == "" {
			authority = value("host")
		}
		n["grpc-opts"] = map[string]any{"grpc-service-name": service, "grpc-authority": authority, "grpc-multi-mode": mode == "multi"}
		return n, nil
	}
	if v := value("type"); v != "" && v != "none" {
		return nil, errors.New("unsupported VMess packet header")
	}
	if network == "ws" {
		opts := map[string]any{"path": value("path")}
		if host := value("host"); host != "" {
			opts["headers"] = map[string]any{"Host": host}
		}
		n["ws-opts"] = opts
	} else if value("host") != "" || value("path") != "" {
		return nil, errors.New("unsupported VMess transport parameters")
	}
	return n, nil
}

func splitLast(s, sep string) (string, string, bool) {
	pos := strings.LastIndex(s, sep)
	if pos < 0 {
		return "", "", false
	}
	return s[:pos], s[pos+len(sep):], true
}

func decodeSSR(rest string) (map[string]any, error) {
	s, ok := subscriptionBase64(rest)
	if !ok {
		return nil, errors.New("invalid SSR payload")
	}
	head, query, _ := strings.Cut(s, "/?")
	parts := strings.Split(head, ":")
	if len(parts) < 6 {
		return nil, errors.New("invalid SSR endpoint")
	}
	offset := len(parts) - 5
	if parts[offset+1] != "origin" || parts[offset+3] != "plain" {
		return nil, errors.New("unsupported SSR protocol or obfuscation")
	}
	password, ok := subscriptionBase64(parts[offset+4])
	if !ok {
		return nil, errors.New("invalid SSR password")
	}
	host := strings.Trim(strings.Join(parts[:offset], ":"), "[]")
	n := map[string]any{"name": "SS " + host, "server": host, "port": parts[offset], "type": "ss", "cipher": parts[offset+2], "password": password}
	q, e := url.ParseQuery(query)
	if e != nil {
		return nil, errors.New("invalid SSR options")
	}
	if name, ok := subscriptionBase64(q.Get("remarks")); ok {
		n["name"] = name
	}
	return n, nil
}

func isQuantumultNode(line string) bool {
	k, _, ok := strings.Cut(line, "=")
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "shadowsocks", "vmess", "vless", "trojan", "http", "socks5":
		return true
	}
	return false
}

func decodeQuantumultNode(line string) (map[string]any, error) {
	k, body, _ := strings.Cut(line, "=")
	k = strings.ToLower(strings.TrimSpace(k))
	if k == "shadowsocks" {
		k = "ss"
	}
	parts := strings.Split(body, ",")
	server, port, err := net.SplitHostPort(strings.TrimSpace(parts[0]))
	if err != nil {
		return nil, errors.New("invalid Quantumult X endpoint")
	}
	n := map[string]any{"name": k + " " + server, "type": k, "server": server, "port": port}
	opts := map[string]string{}
	for _, part := range parts[1:] {
		key, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			return nil, errors.New("invalid Quantumult X option")
		}
		opts[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(val)
	}
	for key, v := range opts {
		switch key {
		case "tag":
			n["name"] = v
		case "method":
			if k == "vless" {
				n["encryption"] = v
			} else {
				n["cipher"] = v
			}
		case "password":
			if k == "vmess" || k == "vless" {
				n["uuid"] = v
			} else {
				n["password"] = v
			}
		case "username":
			n["username"] = v
		case "udp-relay", "over-tls", "tls-verification", "fast-open":
			b, e := subscriptionBool(v)
			if e != nil {
				return nil, e
			}
			switch key {
			case "udp-relay":
				n["udp"] = b
			case "over-tls":
				n["tls"] = b
			case "tls-verification":
				n["skip-cert-verify"] = !b
			case "fast-open":
				n["tfo"] = b
			}
		case "tls-cert-sha256":
			n["tls-cert-sha256"] = v
		case "tls-host":
			n["sni"] = v
		case "obfs", "obfs-host", "obfs-uri", "reality-base64-pubkey", "reality-hex-shortid":
		case "vless-flow":
			n["flow"] = v
		case "aead":
			if k != "vmess" {
				return nil, errors.New("aead requires VMess")
			}
			n["vmess-aead"] = v
		default:
			return nil, errors.New("unsupported Quantumult X option")
		}
	}
	switch opts["obfs"] {
	case "", "none":
	case "wss", "ws":
		n["network"] = "ws"
		if opts["obfs"] == "wss" {
			n["tls"] = true
		}
		ws := map[string]any{"path": opts["obfs-uri"]}
		if h := opts["obfs-host"]; h != "" {
			ws["headers"] = map[string]any{"Host": h}
		}
		n["ws-opts"] = ws
	case "over-tls":
		n["tls"] = true
		if h := opts["obfs-host"]; h != "" {
			if other, _ := n["sni"].(string); other != "" && other != h {
				return nil, errors.New("conflicting Quantumult TLS server names")
			}
			n["sni"] = h
		}
	case "http", "tls":
		if k != "ss" {
			return nil, errors.New("unsupported Quantumult X obfuscation")
		}
		n["plugin"], n["plugin-opts"] = "obfs", map[string]any{"mode": opts["obfs"], "host": opts["obfs-host"]}
	default:
		return nil, errors.New("unsupported Quantumult X obfuscation")
	}
	if key, ok := opts["reality-base64-pubkey"]; ok {
		n["reality-opts"] = map[string]any{"public-key": key, "short-id": opts["reality-hex-shortid"]}
	} else if _, ok := opts["reality-hex-shortid"]; ok {
		return nil, errors.New("REALITY short ID requires a public key")
	}
	return n, nil
}
