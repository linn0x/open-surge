package main

import (
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
)

// Xray's legacy arrays may contain multiple servers and/or users. Preserve
// each usable (server,user) pair as a selectable node sharing the transport.
func (r *subscriptionResult) addXray(node map[string]any, label string) {
	f := subscriptionFields{data: maps.Clone(node)}
	tag := f.text("tag")
	if label == "" || tag != "" && tag != "proxy" && tag != "out" {
		label = tag
	}
	protocol := f.text("protocol")
	if label == "" {
		label = protocol
	}
	warn := func(err error) { r.Warnings = append(r.Warnings, fmt.Sprintf("Skipped %q: %s.", label, err)) }
	switch protocol {
	case "vless", "vmess", "shadowsocks", "socks", "http", "trojan":
	default:
		warn(fmt.Errorf("unsupported Xray outbound %q", protocol))
		return
	}
	settings := f.child("settings")
	stream := f.child("streamSettings")
	mux := f.child("mux")
	if mux.flag("enabled") {
		warn(errors.New("Xray multiplexing is not supported"))
		return
	}
	if mux.err != nil {
		warn(mux.err)
		return
	}
	if bind := f.text("sendThrough"); bind != "" && bind != "0.0.0.0" && bind != "::" {
		warn(errors.New("outbound source binding is not supported"))
		return
	}
	if err := f.finish(); err != nil {
		warn(err)
		return
	}
	base := map[string]any{"type": protocol, "name": label}
	if err := xrayStreamSettings(stream, base); err != nil {
		warn(err)
		return
	}
	if protocol == "trojan" && base["tls"] != true {
		warn(errors.New("only Trojan with TLS is supported"))
		return
	}
	var servers []any
	if raw := settings.take("vnext", "servers"); raw != nil {
		var ok bool
		servers, ok = raw.([]any)
		if !ok {
			warn(errors.New("expected an Xray server list"))
			return
		}
		if err := settings.finish(); err != nil {
			warn(err)
			return
		}
	} else {
		servers = []any{settings.data}
	}
	for _, raw := range servers {
		server, ok := raw.(map[string]any)
		if !ok {
			warn(errors.New("invalid Xray server entry"))
			continue
		}
		s := subscriptionFields{data: maps.Clone(server)}
		endpoint := maps.Clone(base)
		endpoint["server"], endpoint["port"] = s.text("address"), s.text("port")
		users := []any{}
		if raw := s.take("users"); raw != nil {
			users, ok = raw.([]any)
			if !ok {
				warn(errors.New("expected Xray users"))
				continue
			}
		}
		if len(users) == 0 {
			users = []any{s.data}
			s.data = nil
		}
		if err := s.finish(); err != nil {
			warn(err)
			continue
		}
		for _, raw := range users {
			user, ok := raw.(map[string]any)
			if !ok {
				warn(errors.New("invalid Xray user"))
				continue
			}
			u := subscriptionFields{data: maps.Clone(user)}
			delete(u.data, "level")
			delete(u.data, "email")
			target := maps.Clone(endpoint)
			switch protocol {
			case "vmess", "vless":
				target["uuid"] = u.text("id")
				if protocol == "vmess" {
					target["cipher"] = u.text("security")
					target["alterId"] = u.text("alterId")
				} else {
					target["flow"] = u.text("flow")
					target["encryption"] = u.text("encryption")
				}
			case "shadowsocks":
				target["cipher"] = u.text("method")
				target["password"] = u.text("password")
				target["udp"] = true
			case "trojan":
				target["password"] = u.text("password")
			case "socks", "http":
				target["username"] = u.text("user")
				target["password"] = u.text("pass")
			}
			if err := u.finish(); err != nil {
				warn(err)
				continue
			}
			r.add(target, "clash")
		}
	}
}

func xrayStreamSettings(s *subscriptionFields, base map[string]any) error {
	sockopt := s.child("sockopt")
	if value := sockopt.text("tcpFastOpen"); value != "" {
		// Xray also accepts a server queue length. For an outbound socket
		// positive values enable Fast Open and nonpositive values do not.
		if n, err := strconv.ParseInt(value, 10, 32); err == nil {
			base["tfo"] = n > 0
		} else if enabled, err := strconv.ParseBool(value); err == nil {
			base["tfo"] = enabled
		} else {
			return errors.New("invalid Xray tcpFastOpen option")
		}
	}
	if err := sockopt.finish(); err != nil {
		return err
	}
	network := s.text("network", "method")
	switch network {
	case "", "tcp", "raw":
		opt := s.child("tcpSettings", "rawSettings")
		header := opt.child("header")
		if t := header.text("type"); t != "" && t != "none" {
			return errors.New("unsupported Xray TCP header")
		}
		if err := header.finish(); err != nil {
			return err
		}
		if err := opt.finish(); err != nil {
			return err
		}
	case "grpc":
		opt := s.child("grpcSettings")
		base["network"] = "grpc"
		base["grpc-opts"] = map[string]any{"grpc-service-name": opt.text("serviceName"), "grpc-authority": opt.text("authority"), "grpc-multi-mode": opt.flag("multiMode")}
		if err := opt.finish(); err != nil {
			return err
		}
	case "xhttp", "splithttp", "httpupgrade":
		var opt *subscriptionFields
		if network == "httpupgrade" {
			opt = s.child("httpupgradeSettings")
		} else {
			network = "xhttp"
			opt = s.child("xhttpSettings", "splithttpSettings")
		}
		// Xray requires the request host in its own field for these transports.
		if headers, ok := opt.data["headers"].(map[string]any); ok {
			for k := range headers {
				if strings.EqualFold(k, "Host") {
					return errors.New("Xray HTTP transport requires a separate host field")
				}
			}
		}
		base["network"], base[network+"-opts"] = network, opt.data
	case "ws":
		opt := s.child("wsSettings")
		ws := map[string]any{"path": opt.text("path")}
		headers := opt.child("headers")
		if h := opt.text("host"); h != "" {
			if headers.data == nil {
				headers.data = map[string]any{}
			}
			for k := range headers.data {
				if strings.EqualFold(k, "Host") {
					delete(headers.data, k)
				}
			}
			headers.data["Host"] = h
		}
		if headers.err != nil {
			return headers.err
		}
		ws["headers"] = headers.data
		if err := opt.finish(); err != nil {
			return err
		}
		base["network"], base["ws-opts"] = "ws", ws
	default:
		return fmt.Errorf("unsupported Xray %s transport", network)
	}
	switch security := s.text("security"); security {
	case "", "none":
	case "tls":
		base["tls"] = true
		opt := s.child("tlsSettings")
		base["sni"] = opt.text("serverName")
		base["skip-cert-verify"] = opt.flag("allowInsecure")
		base["tls-cert-sha256"] = opt.text("pinnedPeerCertSha256")
		base["alpn"] = opt.list("alpn")
		base["client-fingerprint"] = opt.text("fingerprint")
		if err := opt.finish(); err != nil {
			return err
		}
	case "reality":
		opt := s.child("realitySettings")
		base["tls"] = true
		base["sni"] = opt.text("serverName")
		base["client-fingerprint"] = opt.text("fingerprint")
		base["reality-opts"] = map[string]any{"public-key": opt.text("publicKey", "password"), "short-id": opt.text("shortId"), "spider-x": opt.text("spiderX")}
		// The Xray 'show' option only controls REALITY diagnostic output.
		delete(opt.data, "show")
		if err := opt.finish(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported Xray %s security", security)
	}
	return s.finish()
}
