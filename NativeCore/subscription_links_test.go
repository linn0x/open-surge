package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestMarketShareLinks(t *testing.T) {
	b64 := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	const uuid = "78d0e502-2136-4c6e-b74c-cd5b20589484"
	const pass = "private-fixture"
	checks := []struct{ raw, want string }{
		{"ss://" + b64("aes-128-gcm:"+pass) + "@127.0.0.1:444#SS", "ss,"},
		{"ss://" + b64("aes-128-gcm:"+pass+"@127.0.0.1:444") + "#legacy", "ss,"},
		{"ssr://" + b64("127.0.0.1:444:origin:aes-128-gcm:plain:"+b64(pass)+"/?remarks="+b64("lab")), "ss,"},
		{"vmess://" + b64("{\"add\":\"127.0.0.1\",\"port\":\"443\",\"id\":\""+uuid+"\",\"ps\":\"Test\",\"net\":\"ws\",\"path\":\"/x\",\"tls\":\"tls\"}"), "ws=true"},
		{"vless://" + uuid + "@[::1]:443?security=tls&type=ws&path=%2Fx#ipv6", "ws-path=/x"},
		{"trojan://" + pass + "@127.0.0.1:443?sni=test.example#TLS", "trojan,"},
		{"hy2://" + pass + "@127.0.0.1:443?insecure=1#quic", "hysteria2,"},
		{"socks5://u:" + pass + "@127.0.0.1:1080#local", "socks5,"},
		{"http=127.0.0.1:8888,username=u,password=" + pass + ",tag=Local", "http,"},
	}
	for _, c := range checks {
		var output bytes.Buffer
		if err := convertSubscription(strings.NewReader(b64(c.raw)), &output); err != nil {
			t.Fatal(err)
		}
		var got subscriptionResult
		if err := json.Unmarshal(output.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Lines) != 1 || !strings.Contains(got.Lines[0], c.want) {
			t.Errorf("expected %q, result %v", c.want, got)
		}
	}
}

func TestBadShareLinksKeepSupportedEntries(t *testing.T) {
	raw := "vless://secret-credential@example.test:443?security=reality#x\nsocks5://127.0.0.1:8888#ok"
	var output bytes.Buffer
	if e := convertSubscription(strings.NewReader(raw), &output); e != nil {
		t.Fatal(e)
	}
	var got subscriptionResult
	if e := json.Unmarshal(output.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	if len(got.Lines) != 1 || len(got.Warnings) != 1 || strings.Contains(got.Warnings[0], "secret-credential") {
		t.Fatal(got)
	}
}

func TestShadowrocketVLESSSubscriptions(t *testing.T) {
	const id = "be459c80-fdda-4c7d-8a5f-2b8b864bbd82"
	base := "vless://" + base64.RawStdEncoding.EncodeToString([]byte("none:"+id+"@[::1]:443")) + "?"
	for _, sample := range []struct{ query, want string }{
		{"remarks=Node&obfs=grpc&path=media&tls=1&peer=edge.test", "grpc-service-name=media"},
		{"remarks=Node&obfs=websocket&obfsParam=%7B%22Host%22%3A%22edge.test%22%7D&path=%2Fx&tls=1", "ws-headers="},
		{"remarks=Node&tls=1&peer=edge.test&xtls=2&pbk=PQnQkMqK_N5eBR42LL6kyLuwF_SGfzB7xZewOWD9XHw", "reality-public-key="},
	} {
		out := convertedSubscription(t, base+sample.query)
		if len(out.Lines) != 1 || !strings.HasPrefix(out.Lines[0], "Node =") || !strings.Contains(out.Lines[0], sample.want) {
			t.Fatal(out)
		}
	}
	for _, query := range []string{"obfs=grpc&type=ws", "tls=0&pbk=secret", "xtls=8", "obfs=grpc&path=x&serviceName=y"} {
		out := convertedSubscription(t, base+query)
		if len(out.Lines) != 0 || len(out.Warnings) == 0 {
			t.Fatal(out)
		}
	}
}
