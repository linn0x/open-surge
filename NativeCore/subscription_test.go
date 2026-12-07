package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func convertedSubscription(t *testing.T, input string) subscriptionResult {
	t.Helper()
	var buf bytes.Buffer
	if err := convertSubscription(strings.NewReader(input), &buf); err != nil {
		t.Fatal(err)
	}
	var result subscriptionResult
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSubscriptionMihomoIPVersion(t *testing.T) {
	for mihomo, surge := range map[string]string{"dual": "dual", "ipv4": "v4-only", "ipv6": "v6-only", "ipv4-prefer": "prefer-v4", "ipv6-prefer": "prefer-v6", "invalid": ""} {
		t.Run(mihomo, func(t *testing.T) {
			got := convertedSubscription(t, `proxies: [{type: hysteria2, server: edge.test, port: 443, password: fixture, ip-version: `+mihomo+`}]`)
			if surge == "" {
				if len(got.Lines) != 0 || len(got.Warnings) != 1 {
					t.Fatalf("unexpected result for invalid ip-version: %+v", got)
				}
			} else if len(got.Lines) != 1 || len(got.Warnings) != 0 || !strings.Contains(got.Lines[0], ", ip-version="+surge) {
				t.Fatalf("missing %s in %+v", surge, got)
			}
		})
	}
}

func TestSubscriptionTCPFastOpen(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		enabled     bool
	}{
		{"clash", "proxies: [{type: ss, name: A, server: edge.test, port: 443, cipher: aes-128-gcm, password: test, tfo: true}]", true},
		{"sing-box", `{"outbounds":[{"type":"shadowsocks","server":"edge.test","server_port":443,"method":"aes-128-gcm","password":"test","tcp_fast_open":true}]}`, true},
		{"share-link", "ss://YWVzLTEyOC1nY206dGVzdA@edge.test:443?tfo=1", true},
		{"quantumult-x", "shadowsocks=edge.test:443, method=aes-128-gcm, password=test, fast-open=true, tag=Test", true},
		{"xray", `{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"edge.test","port":443,"method":"aes-128-gcm","password":"test"}]},"streamSettings":{"sockopt":{"tcpFastOpen":256}}}]}`, true},
		{"disabled", "http://edge.test:80?tfo=0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := convertedSubscription(t, tc.input)
			if len(got.Lines) != 1 || len(got.Warnings) != 0 || strings.Contains(got.Lines[0], "tfo=true") != tc.enabled {
				t.Fatalf("unexpected TCP Fast Open conversion: %+v", got)
			}
		})
	}
	for _, link := range []string{"http://edge.test:80?tfo=invalid", "http://edge.test:80?tfo=1&tcp_fast_open=0"} {
		got := convertedSubscription(t, link)
		if len(got.Lines) != 0 || len(got.Warnings) != 1 {
			t.Fatalf("expected one invalid node: %+v", got)
		}
	}
}

func TestVMessBase64ConnectionOptions(t *testing.T) {
	for _, tc := range []struct {
		options string
		valid   bool
	}{
		{`"vmess-aead":false,"tfo":true`, true},
		{`"aead":0,"tcp_fast_open":1`, true},
		{`"aead":false,"vmess-aead":true`, false},
		{`"tfo":true,"tcp_fast_open":false`, false},
		{`"tfo":"invalid"`, false},
	} {
		raw := `{"add":"edge.test","port":80,"id":"00112233-4455-4677-8899-aabbccddeeff",` + tc.options + "}"
		got := convertedSubscription(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(raw)))
		if tc.valid {
			if len(got.Lines) != 1 || len(got.Warnings) != 0 || !strings.Contains(got.Lines[0], "vmess-aead=false") || !strings.Contains(got.Lines[0], "tfo=true") {
				t.Errorf("lost connection option %s: %+v", tc.options, got)
			}
		} else if len(got.Lines) != 0 || len(got.Warnings) != 1 {
			t.Errorf("accepted invalid options %s: %+v", tc.options, got)
		}
	}
}

func TestSubscriptionJSONSurrogatePairs(t *testing.T) {
	input := `{"outbounds":[{"type":"socks","tag":"HK \ud83c\udded\ud83c\uddf0","server":"node.test","server_port":1080,"username":"user","password":"p\uD83D\uDC3C\\ud83d\\udc3c"}]}`
	r := convertedSubscription(t, input)
	if len(r.Warnings) != 0 || len(r.Lines) != 1 || !strings.HasPrefix(r.Lines[0], "HK 🇭🇰 = socks5,") ||
		!strings.Contains(r.Lines[0], `password=p🐼\ud83d\udc3c`) {
		t.Fatalf("conversion = %#v", r)
	}
	for _, invalid := range []string{
		`{"proxies":[],"proxies":[],"remarks":"\ud83d\udc3c"}`,
		`{"proxies":[],"remarks":"\ud83d"}`,
		`{"proxies":[],"remarks":"\udc3c"}`,
	} {
		if err := convertSubscription(strings.NewReader(invalid), &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted malformed or duplicate fields: %s", invalid)
		}
	}
	// These single quotes denote a literal YAML scalar. JSON Unicode escapes
	// must only be interpreted in a JSON document.
	yaml := convertedSubscription(t, `proxies: [{type: socks5, name: Literal, server: a.test, port: 1080, username: u, password: '\ud83d\udc3c'}]`)
	if len(yaml.Lines) != 1 || !strings.Contains(yaml.Lines[0], `password=\ud83d\udc3c`) {
		t.Fatalf("literal YAML credential changed: %#v", yaml)
	}
}

func TestSubscriptionSingBoxNetworkList(t *testing.T) {
	for _, tc := range []struct {
		network       string
		accepted, udp bool
	}{
		{`["tcp","udp"]`, true, true}, {`["udp","tcp"]`, true, true},
		{`["tcp"]`, true, false}, {`[]`, true, true},
		{`"tcp"`, true, false}, {`"tcp,udp"`, true, true},
		{`["udp"]`, false, false}, {`["tcp","unknown"]`, false, false},
	} {
		t.Run(tc.network, func(t *testing.T) {
			input := `{"outbounds":[{"type":"shadowsocks","tag":"test","server":"node.test","server_port":8388,"method":"aes-128-gcm","password":"pw","network":` + tc.network + `}]}`
			got := convertedSubscription(t, input)
			if tc.accepted {
				if len(got.Lines) != 1 || len(got.Warnings) != 0 || strings.Contains(got.Lines[0], "udp-relay=true") != tc.udp {
					t.Fatalf("conversion = %#v", got)
				}
			} else if len(got.Lines) != 0 || len(got.Warnings) != 1 {
				t.Fatalf("network restriction lost: %#v", got)
			}
		})
	}
	vless := convertedSubscription(t, `{"outbounds":[{"type":"vless","tag":"cannot-disable-udp","server":"node.test","server_port":443,"uuid":"13e02f57-8ccc-41ca-87a1-002645a270df","network":["tcp"]}]}`)
	if len(vless.Lines) != 0 || len(vless.Warnings) != 1 || !strings.Contains(vless.Warnings[0], "TCP-only") {
		t.Fatalf("VLESS network restriction lost: %#v", vless)
	}
}

func TestSubscriptionClashNodesAndProviders(t *testing.T) {
	r := convertedSubscription(t, `defaults: &base {type: ss, server: proxy.example, port: 8388, cipher: aes-128-gcm}
proxies:
  - <<: *base
    name: 香港
    password: 00123
    udp: true
  - <<: *base
    name: 香港
    password: 'a, b # c'
  - {name: KCP, type: vless, server: x, port: 443, uuid: abc, network: kcp}
  - {name: Reality, type: vless, server: x, port: 443, uuid: abc, tls: true, reality-opts: {short-id: secret}}
proxy-providers:
  alpha: {type: http, url: 'https://example.test/nodes?token=any', interval: 300, path: ./cache}
  inline: {type: inline, payload: [{name: LOCAL, type: http, server: "::1", port: 80}]}
  broken: {type: file, path: private.yaml}
`)
	if len(r.Lines) != 3 || len(r.Warnings) != 3 || len(r.Providers) != 1 {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Lines[0], "password=00123") || !strings.Contains(r.Lines[1], `香港 (2) = ss`) || !strings.Contains(r.Lines[1], `password="a, b # c"`) {
		t.Fatal(r.Lines)
	}
	if r.Providers[0].Name != "alpha" || r.Providers[0].Interval != 300 || r.Providers[0].URL != "https://example.test/nodes?token=any" {
		t.Fatal(r.Providers)
	}
	if warn := strings.Join(r.Warnings, " "); strings.Contains(warn, "secret") || !strings.Contains(warn, "kcp") || !strings.Contains(warn, "REALITY") {
		t.Fatal(warn)
	}
}

func TestSubscriptionSingBoxTLSWebSocketAndSIP008(t *testing.T) {
	input := `{"outbounds":[{"type":"vmess","tag":"Web","server":"proxy.test","server_port":443,"uuid":"c360c54f-62e2-438d-ad18-160f2b03aea0","security":"aes-128-gcm","alter_id":2,"tls":{"enabled":true,"server_name":"edge.test","alpn":["http/1.1"],"utls":{"enabled":false}},"transport":{"type":"ws","path":"/relay","headers":{"Host":["edge.test"]}}},{"type":"direct","tag":"direct"}]}`
	r := convertedSubscription(t, input)
	if len(r.Lines) != 1 || len(r.Warnings) != 1 {
		t.Fatal(r)
	}
	for _, fragment := range []string{"vmess, proxy.test, 443", "vmess-alter-id=2", "vmess-security=aes-128-gcm", "tls=true", "sni=edge.test", "ws-headers=Host:edge.test", "ws-path=/relay"} {
		if !strings.Contains(r.Lines[0], fragment) {
			t.Fatal(r.Lines)
		}
	}
	payload := `[{"id":"id","remarks":"SS","server":"proxy.test","server_port":8388,"method":"aes-256-gcm","password":"yes","plugin":"","plugin_opts":""}]`
	for _, source := range []string{payload, `{"version":1,"servers":` + payload + `}`} {
		got := convertedSubscription(t, source)
		if len(got.Lines) != 1 || len(got.Warnings) != 0 || !strings.Contains(got.Lines[0], "encrypt-method=aes-256-gcm") {
			t.Fatal(got)
		}
	}
}

func TestSubscriptionRejectsUnsupportedAndMalformedRows(t *testing.T) {
	text := `{"proxies":[{"type":"http","port":1080,"server":"ok","name":"safe"},
		{"type":"ss","server":"proxy","port":24,"name":"plugin","cipher":"aes-128-gcm","password":"secret","plugin":"v2ray-plugin"},
		{"type":"http","server":"x","name":"badPort","port":99999},
		{"type":"http","server":"x","name":"badPassword","port":80,"password":"a\n[Rule]\nFINAL,DIRECT"}]}`
	r := convertedSubscription(t, text)
	if len(r.Lines) != 1 || len(r.Warnings) != 3 || strings.Contains(strings.Join(r.Warnings, " "), "secret") {
		t.Fatal(r)
	}
	for _, input := range []string{"proxies: []\n---\nproxies: []", "proxies: []\nproxies: []", "a: 1", "[unterminated"} {
		if err := convertSubscription(strings.NewReader(input), &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestSubscriptionProtocolRows(t *testing.T) {
	r := convertedSubscription(t, `payload:
- {name: a, type: anytls, server: x, port: 443, password: one, sni: edge}
- {name: b, type: hysteria2, server: x, port: 443, password: two, up: 10 Mbps, down: 20}
- {name: c, type: tuic, server: x, port: 443, uuid: 2dd61d93-75d8-4da4-ac0e-6aece7eac365, password: three}
- {name: d, type: tuic, server: x, port: 443, token: four}
- {name: e, type: snell, server: x, port: 443, psk: five, version: 4, obfs-opts: {mode: http, host: edge}}
- {name: f, type: socks5, server: x, port: 1080, username: u, password: six, tls: true}
- {name: g, type: trojan, server: x, port: 443, password: seven}
- {name: h, type: ssh, server: x, port: 22, username: u, password: eight}
`)
	if len(r.Lines) != 8 || len(r.Warnings) != 0 {
		t.Fatal(r)
	}
	for i, s := range []string{" = anytls", "upload-bandwidth=10", " = tuic-v5", "token=four", "obfs-host=edge", " = socks5-tls", " = trojan", " = ssh"} {
		if !strings.Contains(r.Lines[i], s) {
			t.Fatal(r.Lines[i])
		}
	}
}

func TestSubscriptionYAMLExpansionAndHTTPProvider(t *testing.T) {
	recursive := `proxies: &a [*a]`
	if err := convertSubscription(strings.NewReader(recursive), &bytes.Buffer{}); err == nil {
		t.Fatal("recursive alias accepted")
	}
	r := convertedSubscription(t, `proxy-providers:
  server: {type: http, url: 'http://127.0.0.1:8080/p', interval: 7200}`)
	if len(r.Providers) != 1 || r.Providers[0].Interval != 7200 {
		t.Fatal(r)
	}
}

func TestSubscriptionXrayConfigurationArray(t *testing.T) {
	r := convertedSubscription(t, `[{"remarks":"HK","routing":{"rules":[]},"outbounds":[
	{"protocol":"vless","tag":"proxy","settings":{"vnext":[{"address":"edge.test","port":443,"users":[{"id":"c360c54f-62e2-438d-ad18-160f2b03aea0","encryption":"none"}]}]},
	"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"cert.test"},"wsSettings":{"path":"/ws","host":"host.test"}}},
	{"protocol":"trojan","settings":{"servers":[{"address":"tls.test","port":443,"password":"secret"}]},"streamSettings":{"security":"reality"}}]},
	{"remarks":"SOCKS","outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"local.test","port":1080,"users":[{"user":"u","pass":"a"}]}]}}]},
	{"proxies":[{"name":"HTTP","type":"http","server":"local.test","port":80}],"rules":["MATCH,DIRECT"]}]`)
	if len(r.Lines) != 3 || len(r.Warnings) != 2 {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{"HK = vless", "ws-path=/ws", "ws-headers=Host:host.test", "sni=cert.test"} {
		if !strings.Contains(r.Lines[0], want) {
			t.Fatal(r.Lines[0])
		}
	}
	if !strings.Contains(r.Lines[1], "SOCKS = socks5") || !strings.Contains(r.Lines[1], "username=u") || !strings.Contains(strings.ToLower(strings.Join(r.Warnings, " ")), "reality") {
		t.Fatal(r)
	}
}
