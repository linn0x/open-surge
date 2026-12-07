package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestSubscriptionVLESSHTTPTransports(t *testing.T) {
	const uid = "78d0e502-2136-4c6e-b74c-cd5b20589484"
	const path = "/edge/check"
	const host = "v.example"
	uri := "vless://" + uid + "@127.0.0.1:443?"
	xray := func(network, options string) string {
		return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"%s"},"streamSettings":{"network":"%s","%sSettings":%s}}]}`, uid, network, network, options)
	}
	clash := func(network, options string) string {
		return fmt.Sprintf(`proxies: [{name: C, type: vless, server: 127.0.0.1, port: 443, uuid: %s, network: %s, %s-opts: %s}]`, uid, network, network, options)
	}
	sing := fmt.Sprintf(`{"outbounds":[{"type":"vless","server":"127.0.0.1","server_port":443,"uuid":"%s","transport":{"type":"httpupgrade","path":"%s","host":"%s","headers":{"X-Test":["yes"]}}}]}`, uid, path, host)
	httpQuery := url.Values{"host": {host}, "path": {path}, "headers": {`{"X-Test":"yes"}`}}.Encode()
	tests := []struct {
		sample string
		xhttp  bool
	}{
		{uri + "type=xhttp&mode=stream-one&" + httpQuery, true},
		{uri + "type=xhttp&mode=stream-one&host=" + host + "&path=" + path + "&extra=" + url.QueryEscape(`{"headers":{"X-Test":"yes"}}`), true},
		{xray("splithttp", `{"path":"/edge/check","host":"v.example","mode":"stream-one","headers":{"X-Test":"yes"}}`), true},
		{xray("xhttp", `{"path":"/edge/check","host":"v.example","mode":"stream-one","extra":{"headers":{"X-Test":"yes"}}}`), true},
		{clash("xhttp", `{host: v.example, path: /edge/check, mode: stream-one, headers: {X-Test: "yes"}}`), true},
		{uri + "type=httpupgrade&" + httpQuery, false},
		{xray("httpupgrade", `{"path":"/edge/check","host":"v.example","headers":{"X-Test":"yes"}}`), false},
		{clash("ws", `{v2ray-http-upgrade: true, path: /edge/check, headers: {Host: v.example, X-Test: "yes"}}`), false},
		{sing, false},
	}
	for _, tt := range tests {
		r := convertedSubscription(t, tt.sample)
		if len(r.Lines) != 1 || len(r.Warnings) != 0 {
			t.Fatalf("failed to convert: %v", r.Warnings)
		}
		want := []string{"ws=true", "ws-http-upgrade=true", "ws-path=" + path, "ws-headers=Host:" + host + "|X-Test:yes"}
		if tt.xhttp {
			want = []string{"xhttp=true", "xhttp-path=" + path, "xhttp-host=" + host, "xhttp-mode=stream-one", "xhttp-headers=X-Test:yes"}
		}
		for _, field := range want {
			if !strings.Contains(r.Lines[0], field) {
				t.Fatalf("missing %s in %s", field, r.Lines[0])
			}
		}
	}
	for _, sample := range []string{
		uri + "type=xhttp&extra=" + url.QueryEscape(`{"downloadSettings":{}}`), uri + "type=xhttp&security=tls&alpn=h3", uri + "type=xhttp&flow=xtls-rprx-vision",
		uri + "type=httpupgrade&mode=auto", uri + "type=xhttp&mode=unknown", uri + "type=xhttp&serviceName=test",
		uri + "type=httpupgrade&security=reality&sni=cert.test&pbk=" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)),
		xray("xhttp", `{"extra":{"noGRPCHeader":true}}`), xray("xhttp", `{"downloadSettings":{}}`),
		xray("xhttp", `{"headers":{"Host":"unexpected.test"}}`), xray("xhttp", `{"headers":{"Connection":"upgrade"}}`),
		clash("xhttp", `{download-settings: {host: download.test}}`), clash("ws", `{v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true}`),
	} {
		r := convertedSubscription(t, sample)
		if len(r.Lines) != 0 || len(r.Warnings) != 1 {
			t.Fatalf("invalid transport accepted: %v %v", r.Lines, r.Warnings)
		}
	}
}

func TestSubscriptionRealityGRPCRoundTripAcrossFormats(t *testing.T) {
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x35}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pin := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	const uid = "78d0e502-2136-4c6e-b74c-cd5b20589484"
	inputs := map[string]string{
		"vless URI": fmt.Sprintf("vless://%s@127.0.0.1:8443?type=grpc&serviceName=api&authority=edge.test&mode=multi&security=reality&sni=cert.test&pbk=%s&sid=0123&spx=%%2Findex&fp=chrome#Client", uid, pin),
		"mihomo": fmt.Sprintf(`proxies:
- name: Client
  type: vless
  server: 127.0.0.1
  port: 8443
  uuid: %s
  network: grpc
  grpc-opts: {grpc-service-name: api, grpc-authority: edge.test, grpc-multi-mode: true}
  tls: true
  servername: cert.test
  client-fingerprint: chrome
  reality-opts: {public-key: %s, short-id: "0123", spider-x: /index}`, uid, pin),
		"sing-box": fmt.Sprintf(`{"outbounds":[{"type":"vless","tag":"Client","server":"127.0.0.1","server_port":8443,"uuid":"%s","tls":{"enabled":true,"server_name":"cert.test","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"%s","short_id":"0123","spider_x":"/index"}},"transport":{"type":"grpc","service_name":"api","authority":"edge.test","multi_mode":true}}]}`, uid, pin),
		"xray":     fmt.Sprintf(`{"outbounds":[{"tag":"Client","protocol":"vless","settings":{"address":"127.0.0.1","port":8443,"id":"%s","encryption":"none"},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"api","authority":"edge.test","multiMode":true},"security":"reality","realitySettings":{"serverName":"cert.test","publicKey":"%s","shortId":"0123","spiderX":"/index","fingerprint":"chrome"}}}]}`, uid, pin),
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			result := convertedSubscription(t, input)
			if len(result.Lines) != 1 || len(result.Warnings) != 0 {
				t.Fatalf("failed to convert: %v", result.Warnings)
			}
			for _, field := range []string{"tls=true", "sni=cert.test", "transport=grpc", "grpc-service-name=api", "grpc-authority=edge.test", "grpc-multi-mode=true", "client-fingerprint=chrome", "reality-public-key=" + pin, "reality-short-id=0123", "reality-spider-x=/index"} {
				if !strings.Contains(result.Lines[0], field) {
					t.Fatalf("missing %s in %s", field, result.Lines[0])
				}
			}
		})
	}
	for _, input := range []string{
		fmt.Sprintf("vless://%s@127.0.0.1:8443?security=reality&pbk=%s&sid=0123&sni=cert.test&flow=xtls-rprx-vision#Client", uid, pin),
		fmt.Sprintf("vless=127.0.0.1:8443, method=none, password=%s, obfs=over-tls, obfs-host=cert.test, reality-base64-pubkey=%s, reality-hex-shortid=0123, vless-flow=xtls-rprx-vision, tag=Client", uid, pin),
	} {
		r := convertedSubscription(t, input)
		if len(r.Lines) != 1 || !strings.Contains(r.Lines[0], "vless-flow=xtls-rprx-vision") || !strings.Contains(r.Lines[0], "sni=cert.test") {
			t.Fatal(r.Warnings)
		}
	}
}

func TestSubscriptionGRPCCredentialsAndInvalidCombination(t *testing.T) {
	const uid = "78d0e502-2136-4c6e-b74c-cd5b20589484"
	vmess, _ := json.Marshal(map[string]string{"v": "2", "ps": "lab", "add": "127.0.0.1", "port": "443", "id": uid, "scy": "auto", "net": "grpc", "type": "gun", "path": "rpc", "host": "h.test", "tls": "tls", "sni": "h.test", "fp": "chrome"})
	samples := []string{"vmess://" + base64.RawStdEncoding.EncodeToString(vmess), "trojan://pw@127.0.0.1:443?type=grpc&serviceName=rpc&security=tls&sni=h.test&fp=chrome"}
	for _, sample := range samples {
		r := convertedSubscription(t, sample)
		if len(r.Lines) != 1 || !strings.Contains(r.Lines[0], "grpc-service-name=rpc") || !strings.Contains(r.Lines[0], "client-fingerprint=chrome") {
			t.Fatal(r.Warnings)
		}
	}
	for _, sample := range []string{
		"vless://" + uid + "@127.0.0.1:443?type=grpc&security=tls&flow=xtls-rprx-vision",
		"vless://" + uid + "@127.0.0.1:443?security=reality&sni=x",
		"vless://" + uid + "@127.0.0.1:443?security=tls&pbk=ignored",
		"trojan://pw@127.0.0.1:443?type=grpc&security=none",
	} {
		r := convertedSubscription(t, sample)
		if len(r.Lines) != 0 || len(r.Warnings) != 1 {
			t.Fatal(r)
		}
	}
}

func TestSubscriptionCertificatePins(t *testing.T) {
	pin := strings.Repeat("13", 32)
	inputs := []string{
		"trojan://pw@node.test:443?security=tls&pcs=" + pin,
		`{"outbounds":[{"protocol":"trojan","settings":{"address":"node.test","port":443,"password":"pw"},"streamSettings":{"security":"tls","tlsSettings":{"pinnedPeerCertSha256":"` + pin + `"}}}]}`,
		`proxies: [{name: C, type: trojan, server: node.test, port: 443, password: pw, fingerprint: "` + pin + `"}]`,
		"trojan=node.test:443, password=pw, over-tls=true, tls-cert-sha256=" + pin,
	}
	for _, input := range inputs {
		r := convertedSubscription(t, input)
		if len(r.Lines) != 1 || len(r.Warnings) != 0 || !strings.Contains(r.Lines[0], "tls-cert-sha256="+pin) {
			t.Fatal(r.Warnings)
		}
	}
	invalid := []string{
		"trojan://pw@node.test:443?pcs=not-a-pin",
		"vless://id@node.test:443?security=none&pcs=" + pin,
		"trojan=node.test:443, password=pw, over-tls=true, tls-pubkey-sha256=" + pin,
	}
	for _, input := range invalid {
		r := convertedSubscription(t, input)
		if len(r.Lines) != 0 || len(r.Warnings) != 1 {
			t.Fatal(r)
		}
	}
}
