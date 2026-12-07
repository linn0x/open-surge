package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSubscriptionHysteriaHopping(t *testing.T) {
	const singNode = `{"type":"hysteria2","server":"edge.test","password":"fixture","server_ports":["443:443","5000:6000"],"tls":{"enabled":true},"hop_interval":"1m","hop_interval_max":"60s"}`
	const link = "hy2://test%2Fpassword@[2001:db8::1]:443,5000-6000/?sni=edge.test#Example"
	for _, tc := range []struct {
		name, input, endpoint, ports, interval string
	}{
		{"mihomo", `proxies: [{type: hysteria2, name: Sample, server: edge.test, port: 123, password: fixture, ports: "443,5000-6000/7777", hop-interval: 60}]`, "edge.test, 123", "443;5000-6000;7777", "60"},
		{"mihomo-without-primary", `{type: hysteria2, server: edge.test, password: fixture, ports: "444-500/7777"}`, "edge.test, 444", "444-500;7777", ""},
		{"sing-box-single", singNode, "edge.test, 443", "443;5000-6000", "60"},
		{"sing-box-outbounds", `{"outbounds":[` + singNode + `]}`, "edge.test, 443", "443;5000-6000", "60"},
		{"sing-box-open-end", strings.Replace(singNode, "5000:6000", "5000:", 1), "edge.test, 443", "443;5000-65535", "60"},
		{"official-uri", link, "2001:db8::1, 443, password=test/password, sni=edge.test", "443;5000-6000", ""},
		{"base64", base64.StdEncoding.EncodeToString([]byte(link)), "2001:db8::1, 443, password=test/password, sni=edge.test", "443;5000-6000", ""},
		{"range-uri", "hysteria2://fixture@edge.test:5000-6000", "edge.test, 5000", "5000-6000", ""},
		{"query-uri", "hysteria2://fixture@edge.test:123/?mport=443%2C5000-6000&mportHopInt=20s", "edge.test, 123", "443;5000-6000", "20"},
		{"interval-only", `proxies: [{type: hysteria2, server: edge.test, port: 443, password: fixture, hop-interval: 30}]`, "edge.test, 443", "", "30"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := convertedSubscription(t, tc.input)
			if len(got.Lines) != 1 || len(got.Warnings) > 0 {
				t.Fatalf("expected one usable node, got %+v", got)
			}
			line := got.Lines[0]
			if !strings.Contains(line, " = hysteria2, "+tc.endpoint) {
				t.Fatalf("wrong endpoint: %s", line)
			}
			fields := strings.Split(line, ", ")
			for _, option := range []struct{ key, want string }{{"port-hopping", tc.ports}, {"port-hopping-interval", tc.interval}} {
				actual := ""
				for _, field := range fields {
					if value, found := strings.CutPrefix(field, option.key+"="); found {
						actual = value
					}
				}
				if actual != option.want {
					t.Errorf("%s = %q, want %q in %s", option.key, actual, option.want, line)
				}
			}
		})
	}
}

func TestSubscriptionHysteriaHoppingRejectsInvalid(t *testing.T) {
	const node = `{"type":"hysteria2","server":"edge.test","server_port":443,"password":"fixture","tls":{"enabled":true},`
	for _, input := range []string{
		node + `"server_ports":[""]}`,
		node + `"server_ports":["443;55"]}`,
		node + `"server_ports":["65536:65537"]}`,
		node + `"server_ports":["5000:4000"]}`,
		node + `"server_ports":["5000:6000"],"hop_interval":"15s","hop_interval_max":"30s"}`,
		node + `"server_ports":["5000:6000"],"hop_interval":"5.5s"}`,
		`proxies: [{type: hysteria2, server: edge.test, port: 123, password: fixture, ports: "65536-65537", hop-interval: 30}]`,
		"hy2://fixture@edge.test:443,555?mport=443",
		"hy2://fixture@edge.test:443?mport=443&mport=555",
		"hy2://fixture@edge.test:443,",
		"trojan://fixture@edge.test:443?mport=443",
	} {
		got := convertedSubscription(t, input)
		if len(got.Lines) != 0 || len(got.Warnings) != 1 || strings.Contains(got.Warnings[0], "fixture") {
			t.Errorf("expected one warning without credentials, got %+v for %s", got, input)
		}
	}
}
