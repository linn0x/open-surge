package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPonteLocalAndUnregisteredRouting(t *testing.T) {
	cfg := routingFixture(t, map[string]any{"ponte": map[string]any{"local-name": "this-mac", "client-proxy-name": "DIRECT", "server-proxy-name": []string{"DIRECT"}}, "proxy-groups": []map[string]any{{"name": "PonteGroup", "type": "select", "proxies": []string{"DEVICE:this-mac", "DEVICE:Remote"}}}, "rules": []string{"DOMAIN,self.test,PonteGroup", "MATCH,REJECT"}})
	for _, tc := range []struct{ host, leaf, address string }{{"this-mac.sgponte", "DIRECT", "127.0.0.1:80"}, {"REMOTE.sgponte.", "DEVICE:remote", "REMOTE.sgponte.:80"}, {"self.test", "DIRECT", "self.test:80"}} {
		d, e := cfg.Decide(context.Background(), RouteInput{Host: tc.host, Port: 80, Network: "tcp"}, "rule", nil)
		if e != nil || d.Leaf != tc.leaf || d.Address != tc.address {
			t.Errorf("%s: %+v, %v", tc.host, d, e)
		}
	}
	// Even a DIRECT dial or a custom DNS lookup cannot leak the reserved name.
	for _, host := range []string{"unregistered.sgponte", "unregistered.SGPONTE."} {
		if _, e := cfg.lookupWith(context.Background(), host, []*net.Resolver{}); e == nil || !strings.Contains(e.Error(), "Ponte") {
			t.Fatalf("DNS %s: %v", host, e)
		}
		if c, e := cfg.Dial(context.Background(), "tcp", net.JoinHostPort(host, "80"), "DIRECT"); e == nil {
			c.Close()
			t.Fatal("unexpected off-device connection")
		}
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	c, e := cfg.Dial(context.Background(), "tcp", net.JoinHostPort("this-mac.sgponte", port), "DIRECT")
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	cfg.Secret = "test-control-key"
	rt, e := newRuntime(cfg, t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer rt.Close()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/ponte/restart", nil)
	req.Header.Set("X-Key", cfg.Secret)
	rt.ControllerHandler().ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatalf("disabled restart HTTP %d", w.Code)
	}
}

func TestPonteOriginalBridgeForwarding(t *testing.T) {
	// A private fixture models the two explicit vendor input sockets. It alone
	// chooses the origin for names which must never reach system/public DNS.
	for _, kind := range []string{"http", "socks5"} {
		t.Run(kind, func(t *testing.T) {
			origin, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			go func() {
				for {
					c, e := origin.Accept()
					if e != nil {
						return
					}
					go func() { defer c.Close(); io.Copy(c, c) }()
				}
			}()
			packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer packets.Close()
			go func() {
				b := make([]byte, 4096)
				for {
					n, p, e := packets.ReadFrom(b)
					if e != nil {
						return
					}
					packets.WriteTo(b[:n], p)
				}
			}()
			listener := func(expected string) int {
				return mixedFixture(t, func(ctx context.Context, network, address, _ string) (net.Conn, error) {
					if address != expected {
						return nil, fmt.Errorf("unexpected destination %s", address)
					}
					endpoint := origin.Addr().String()
					if network == "udp" {
						endpoint = packets.LocalAddr().String()
					}
					return new(net.Dialer).DialContext(ctx, network, endpoint)
				}).(*net.TCPAddr).Port
			}
			cfg := routingFixture(t, map[string]any{"ponte": map[string]any{"hostname-bridge": "Surge", "device-bridges": map[string]string{"HomeMac": "Home port"}}, "proxies": []PolicyConfig{{Name: "Surge", Type: kind, Server: "127.0.0.1", Port: listener("homemac.sgponte:1234"), UDP: true}, {Name: "Home port", Type: kind, Server: "127.0.0.1", Port: listener("remote-only.invalid:4321"), UDP: true}}, "rules": []string{"DOMAIN,remote-only.invalid,DEVICE:HomeMac", "MATCH,REJECT"}})
			ctx := context.Background()
			for _, tc := range []struct {
				host string
				port int
			}{{"HomeMac.SGPONTE.", 1234}, {"remote-only.invalid", 4321}} {
				for _, network := range []string{"tcp", "udp"} {
					d, err := cfg.Decide(ctx, RouteInput{Host: tc.host, Port: tc.port, Network: network}, "rule", nil)
					if err != nil {
						t.Fatal(err)
					}
					c, err := cfg.Dial(ctx, network, d.Address, d.Leaf)
					if network == "udp" && kind == "http" {
						if err == nil {
							c.Close()
							t.Fatal("HTTP bridge accepted UDP")
						}
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					c.SetDeadline(time.Now().Add(time.Second))
					mustWrite(t, c, []byte("bridge"))
					if string(exact(t, c, 6)) != "bridge" {
						t.Fatal("payload lost")
					}
					c.Close()
				}
			}
			if _, err := cfg.lookupWith(ctx, "homemac.sgponte", nil); err == nil {
				t.Fatal("escaped reserved DNS")
			}
			if _, err := cfg.Dial(ctx, "tcp", "missing.sgponte:1", "DIRECT"); err == nil {
				t.Fatal("failed proxy retried directly")
			}
			if _, err := cfg.Dial(ctx, "tcp", "remote-only.invalid:4321", "DEVICE:NotMapped"); err == nil {
				t.Fatal("unmapped device reused a bridge")
			}
		})
	}
}

func TestPonteBridgeRequiresDedicatedLoopback(t *testing.T) {
	for _, p := range []PolicyConfig{{Name: "Surge", Type: "socks5", Server: "proxy.test", Port: 6153}, {Name: "Surge", Type: "http", Server: "192.0.2.1", Port: 6152}, {Name: "Surge", Type: "http", Server: "127.0.0.1", Port: 9000}, {Name: "Surge", Type: "http", Server: "::1", Port: 6152, DialerProxy: "DIRECT"}} {
		cfg := CoreConfig{MixedPort: 9000, policies: map[string]PolicyConfig{"Surge": p}, Ponte: ponteSettings{HostnameBridge: "Surge"}}
		if err := cfg.compilePonte(nil); err == nil {
			t.Fatalf("invalid bridge %+v", p)
		}
	}
	cfg := CoreConfig{MixedPort: 9000, policies: map[string]PolicyConfig{"Surge": {Type: "socks5", Server: "::1", Port: 6153}}, Ponte: ponteSettings{HostnameBridge: "Surge", DeviceBridges: map[string]string{"home": "Surge"}}}
	if err := cfg.compilePonte(nil); err == nil {
		t.Fatal("undifferentiated original listener accepted for explicit device policy")
	}
}

func TestPonteBridgeKnownListeners(t *testing.T) {
	original := PolicyConfig{Name: "Original", Type: "socks5", Server: "127.0.0.1", Port: 6200}
	for _, tc := range []struct {
		name      string
		configure func(*CoreConfig)
		blocked   bool
	}{
		{"mixed", func(c *CoreConfig) { c.MixedPort = 6200 }, true},
		{"controller", func(c *CoreConfig) { c.ExternalController = "127.0.0.1:6200" }, true},
		{"mapped controller", func(c *CoreConfig) { c.ExternalController = "[::ffff:127.0.0.1]:6200" }, true},
		{"Snell", func(c *CoreConfig) { c.SnellServer = snellInbound{Interface: "0.0.0.0", Port: 6200} }, true},
		{"device hostname", func(c *CoreConfig) { c.DeviceServer = &managedDevice{Endpoint: "localhost:6200"} }, true},
		{"device wildcard", func(c *CoreConfig) { c.DeviceServer = &managedDevice{Endpoint: "[::]:6200"} }, true},
		{"forward", func(c *CoreConfig) { c.byListener = map[string]portForward{"127.0.0.1:6200": {}} }, true},
		{"distinct family", func(c *CoreConfig) { c.ExternalController = "[::1]:6200" }, false},
		{"distinct loopback", func(c *CoreConfig) { c.BindAddress = "::1"; c.MixedPort = 6200 }, false},
		{"separate device port", func(c *CoreConfig) { c.DeviceServer = &managedDevice{Endpoint: "127.0.0.1:6201"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := CoreConfig{MixedPort: 8000, policies: map[string]PolicyConfig{"Original": original}}
			tc.configure(&c)
			err := c.validatePonteBridge("Original")
			if (err != nil) != tc.blocked {
				t.Fatalf("blocked=%v: %v", tc.blocked, err)
			}
		})
	}
}

func TestPonteBridgeReloadRefusesLoopAndKeepsPriorRoute(t *testing.T) {
	cfg := routingFixture(t, map[string]any{"secret": "fixture", "proxies": []PolicyConfig{{Name: "Original", Type: "socks5", Server: "127.0.0.1", Port: 6153}}, "ponte": map[string]any{"hostname-bridge": "Original"}, "port-forwarding": []portForward{{Listen: "0.0.0.0:19519", Target: "127.0.0.1:22"}}})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err = json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	v["proxies"].([]any)[0].(map[string]any)["port"] = 19519
	altered, _ := json.Marshal(v)
	body, _ := json.Marshal(map[string]string{"payload": string(altered)})
	req := httptest.NewRequest("PUT", "/configs", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer fixture")
	out := httptest.NewRecorder()
	rt.ControllerHandler().ServeHTTP(out, req)
	if out.Code != 400 || !strings.Contains(out.Body.String(), "port forwarding") {
		t.Fatalf("invalid candidate HTTP %d: %s", out.Code, out.Body.String())
	}
	active, _, _ := rt.snapshot()
	if active != cfg || active.bridgeEndpoint("Original") != "127.0.0.1:6153" {
		t.Fatal("rejected reload replaced the prior route")
	}
}

func TestPonteAndHTTPDebuggerReserveDistinctEndpoints(t *testing.T) {
	cfg := routingFixture(t, map[string]any{"secret": "fixture", "proxies": []PolicyConfig{{Name: "Original", Type: "socks5", Server: "127.0.0.1", Port: 6153}}, "ponte": map[string]any{"device-bridges": map[string]string{"home": "Original"}}})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	controller := rt.ControllerHandler()
	request := func(method, path string, body any, want int) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer fixture")
		out := httptest.NewRecorder()
		controller.ServeHTTP(out, req)
		if out.Code != want {
			t.Fatalf("%s %s HTTP %d: %s", method, path, out.Code, out.Body.String())
		}
	}
	request("PUT", "/debug-listener/run", map[string]int{"port": 6153}, 400)
	request("PUT", "/debug-listener/run", map[string]int{"port": 18189}, 200)
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err = json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	settings["proxies"].([]any)[0].(map[string]any)["port"] = 18189
	cand, _ := json.Marshal(settings)
	body := map[string]string{"payload": string(cand)}
	request("PUT", "/configs", body, 400)
	request("DELETE", "/debug-listener/stale", nil, 200)
	request("PUT", "/configs", body, 400)
	request("DELETE", "/debug-listener/run", nil, 200)
	request("PUT", "/configs", body, 200)
}
