package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestXrayConfigRejectsUnusableSettings(t *testing.T) {
	base := PolicyConfig{Type: "vless", Server: "127.0.0.1", Port: 443, UUID: "51f6c643-4bfc-4712-8450-309151bd3e4e"}
	for _, mutate := range []func(*PolicyConfig){
		func(p *PolicyConfig) { p.GRPCServiceName = "rpc" },
		func(p *PolicyConfig) { p.GRPCAuthority = "g.test" },
		func(p *PolicyConfig) { p.GRPCMultiMode = true },
		func(p *PolicyConfig) { p.RealityShortID = "0123" },
		func(p *PolicyConfig) { p.RealitySpiderX = "/" },
		func(p *PolicyConfig) { p.Transport = "grpc"; p.WS = true },
		func(p *PolicyConfig) { p.Transport = "grpc"; p.Flow = "xtls-rprx-vision"; p.TLS = true },
		func(p *PolicyConfig) { p.RealityPublicKey = "invalid"; p.TLS = true; p.SNI = "name.test" },
		func(p *PolicyConfig) { p.Type = "vmess"; p.AlterID = 3; p.Transport = "grpc" },
		func(p *PolicyConfig) { p.ClientFingerprint = "chrome"; p.TLS = true; p.SkipCertVerify = true },
		func(p *PolicyConfig) { p.HTTPTransportPath = "/unexpected" },
		func(p *PolicyConfig) { p.HTTPTransportHost = "unexpected.test" },
		func(p *PolicyConfig) { p.HTTPTransportHeaders = map[string]string{"X-Test": "value"} },
		func(p *PolicyConfig) { p.XHTTPMode = "stream-one" },
		func(p *PolicyConfig) { p.Transport = "xhttp"; p.XHTTPMode = "stream-two" },
		func(p *PolicyConfig) { p.Transport = "xhttp"; p.Type = "vmess" },
		func(p *PolicyConfig) { p.Transport = "httpupgrade"; p.XHTTPMode = "auto" },
		func(p *PolicyConfig) { p.Transport = "httpupgrade"; p.RealityPublicKey = "x"; p.SNI = "cert.test" },
		func(p *PolicyConfig) { p.Transport = "xhttp"; p.TLS = true; p.ALPN = []string{"h3"} },
		func(p *PolicyConfig) {
			p.Transport = "xhttp"
			p.HTTPTransportHeaders = map[string]string{"Host": "bad.test"}
		},
		func(p *PolicyConfig) { p.Transport = "xhttp"; p.GRPCServiceName = "rpc" },
	} {
		p := base
		mutate(&p)
		if !usesXray(p) {
			t.Fatal("advanced fields went to a different transport")
		}
		if _, err := xrayOutbound(p, "carrier"); err == nil {
			t.Fatal("invalid Xray configuration accepted")
		}
	}
}

func TestXraySerializedOutbounds(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	for _, p := range []PolicyConfig{
		{Type: "vless", TLS: true, Flow: "xtls-rprx-vision", RealityPublicKey: key, RealityShortID: "aa12", RealitySpiderX: "/welcome"},
		{Type: "vless", Transport: "grpc", GRPCServiceName: "svc", GRPCAuthority: "edge.test", GRPCMultiMode: true, RealityPublicKey: key},
		{Type: "vless", Transport: "xhttp", HTTPTransportPath: "/xhttp", HTTPTransportHost: "edge.test", XHTTPMode: "stream-one", HTTPTransportHeaders: map[string]string{"X-Test": "data"}, RealityPublicKey: key},
		{Type: "vless", Transport: "xhttp", TLS: true, XHTTPMode: "packet-up", ALPN: []string{"http/1.1"}},
		{Type: "vless", Transport: "httpupgrade", TLS: true, HTTPTransportPath: "/up", HTTPTransportHost: "edge.test", HTTPTransportHeaders: map[string]string{"X-Test": "data"}},
		{Type: "trojan", Password: "example", Transport: "grpc", TLS: true, ClientFingerprint: "chrome"},
		{Type: "vmess", Transport: "grpc", Cipher: "aes-128-gcm"},
		{Type: "vmess", WS: true, WSPath: "/ws", WSHeaders: map[string]string{"Host": "host.test", "X-Test": "value"}, TLS: true, ClientFingerprint: "firefox"},
	} {
		p.UUID = "51f6c643-4bfc-4712-8450-309151bd3e4e"
		p.Server = "node.test"
		p.Port = 443
		out, err := xrayOutbound(p, "carrier")
		if err != nil {
			t.Fatal(err)
		}
		stream := out["streamSettings"].(map[string]any)
		if stream["sockopt"].(map[string]any)["dialerProxy"] != "carrier" {
			t.Fatal("carrier omitted")
		}
		if p.WS && stream["wsSettings"].(map[string]any)["host"] != "host.test" {
			t.Fatal("WebSocket host omitted")
		}
		if p.Transport == "xhttp" || p.Transport == "httpupgrade" {
			opt := stream[p.Transport+"Settings"].(map[string]any)
			if opt["path"] != p.HTTPTransportPath || opt["host"] != p.HTTPTransportHost || p.Transport == "xhttp" && opt["mode"] != p.XHTTPMode {
				t.Fatalf("HTTP transport options changed: %v", opt)
			}
			if headers := opt["headers"].(map[string]string); headers["X-Test"] != p.HTTPTransportHeaders["X-Test"] {
				t.Fatal("lost HTTP header")
			}
		}
		if p.RealityPublicKey != "" && stream["realitySettings"].(map[string]any)["serverName"] != p.Server {
			t.Fatal("default SNI not forwarded")
		}
		exe := os.Getenv("OPEN_SURGE_XRAY")
		if exe == "" {
			continue
		}
		carrier := map[string]any{"tag": "carrier", "protocol": "freedom"}
		body, err := json.Marshal(map[string]any{"outbounds": []any{out, carrier}})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(exe, "run", "-test", "-config", "stdin:")
		cmd.Stdin = bytes.NewReader(body)
		if log, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Xray rejected %s/%s: %s", p.Type, p.Transport, strings.TrimSpace(string(log)))
		}
	}
}

func TestXrayPinsAuthenticateWithoutInsecureTLS(t *testing.T) {
	pin := strings.Repeat("34", 32)
	p := PolicyConfig{Type: "trojan", Server: "node.test", Port: 443, Password: "pw", TLSPin: strings.TrimSuffix(strings.Repeat("34:", 32), ":"), SkipCertVerify: true}
	out, err := xrayOutbound(p, "")
	if err != nil {
		t.Fatal(err)
	}
	tls := out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tls["pinnedPeerCertSha256"] != pin || tls["allowInsecure"] != nil {
		t.Fatal(tls)
	}
	p.TLSPin = ""
	p.SkipCertVerify = false
	out, err = xrayOutbound(p, "")
	if err != nil {
		t.Fatal(err)
	}
	tls = out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tls["pinnedPeerCertSha256"] != nil || tls["allowInsecure"] != nil {
		t.Fatal(tls)
	}
}

func TestRealityAcceptsBothBase64AlphabetsAndPadding(t *testing.T) {
	key := bytes.Repeat([]byte{0xfb}, 32)
	want := base64.RawURLEncoding.EncodeToString(key)
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		p := PolicyConfig{Type: "vless", Server: "edge.test", Port: 443, UUID: "user", TLS: true, RealityPublicKey: encoding.EncodeToString(key)}
		out, err := xrayOutbound(p, "")
		if err != nil {
			t.Fatal(err)
		}
		reality := out["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
		if reality["publicKey"] != want {
			t.Fatal("public key not normalized")
		}
	}
}
