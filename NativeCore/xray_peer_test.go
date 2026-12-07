package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func xrayH2Server(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	// A rejected REALITY key can trigger ordinary TLS attempts against this fixture.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func xrayUDPEcho(t *testing.T, address string) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [8192]byte
		for {
			n, remote, err := socket.ReadFrom(packet[:])
			if err != nil {
				return
			}
			if _, err := socket.WriteTo(append([]byte("udp-origin "), packet[:n]...), remote); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { socket.Close(); <-done })
}

func startXrayPeer(t *testing.T, binary string, cfg map[string]any, address string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "peer.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "peer.log")
	log, err := os.Create(logFile)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, "run", "-c", path)
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Start()
	log.Close()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			data, _ := os.ReadFile(logFile)
			t.Logf("Reference peer: %s", data)
		}
	})
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		select {
		case <-done:
			t.Fatal("Xray reference peer exited before listening")
		default:
		}
		if conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
			conn.Close()
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("Xray reference peer did not listen")
}

func xrayFixtureKey(t *testing.T) (private, public string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

// A tiny test-only launcher records actual helper processes; the installed Xray
// program continues with the same PID. This lets the test observe retirement.
func xrayFixtureLauncher(t *testing.T, binary string) func() []int {
	t.Helper()
	dir := t.TempDir()
	launcher, logPath := filepath.Join(dir, "xray"), filepath.Join(dir, "pids")
	script := "#!/bin/sh\nprintf '%s\\n' \"$$\" >> \"$OPENSURGE_TEST_XRAY_PIDS\"\nexec \"$OPENSURGE_TEST_XRAY_BINARY\" \"$@\"\n"
	if err := os.WriteFile(launcher, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENSURGE_TEST_XRAY_PIDS", logPath)
	t.Setenv("OPENSURGE_TEST_XRAY_BINARY", binary)
	t.Setenv("OPEN_SURGE_XRAY", launcher)
	return func() []int {
		data, err := os.ReadFile(logPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		var ids []int
		for _, token := range strings.Fields(string(data)) {
			pid, err := strconv.Atoi(token)
			if err != nil || pid <= 1 {
				t.Fatalf("Invalid test helper PID %q", token)
			}
			ids = append(ids, pid)
		}
		return ids
	}
}

func waitXrayHelpers(t *testing.T, ids []int) {
	t.Helper()
	if len(ids) == 0 {
		t.Fatal("No Xray client process was launched")
	}
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		live := slices.ContainsFunc(ids, func(pid int) bool { return !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) })
		if !live {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("An Xray client process survived retirement (observed PIDs %v)", ids)
}

func checkXrayCoreProcess(t *testing.T, binary string, profile map[string]any, origin *httptest.Server) {
	t.Helper()
	portOf := func(address string) int {
		_, value, _ := net.SplitHostPort(address)
		port, _ := strconv.Atoi(value)
		return port
	}
	mixed, controller := freeForwardAddress(t), freeForwardAddress(t)
	for mixed == controller {
		controller = freeForwardAddress(t)
	}
	profile["mixed-port"], profile["external-controller"], profile["secret"] = portOf(mixed), controller, "local-test"
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-parent-stdin", "-d", dir, "-f", config)
	// Exercise sibling-discovery in the real executable, independent of the test's PID-monitoring launcher.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(e string) bool { return strings.HasPrefix(e, "OPEN_SURGE_XRAY=") })
	lifetime, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exit := make(chan error, 1)
	go func() { exit <- cmd.Wait() }()
	defer func() {
		lifetime.Close()
		if err := <-exit; err != nil {
			t.Errorf("core shutdown: %v", err)
		}
	}()
	for {
		probe, err := net.DialTimeout("tcp", mixed, 100*time.Millisecond)
		if err == nil {
			probe.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal("built core did not open its explicit proxy listener")
		}
		time.Sleep(25 * time.Millisecond)
	}
	transport := origin.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: mixed})
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	response, err := client.Get("https://127.0.0.1:1/explicit-proxy")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "origin /explicit-proxy" {
		t.Fatalf("explicit proxy returned %d %q: %v", response.StatusCode, body, err)
	}
}

func TestXrayPeerInterop(t *testing.T) {
	binary := os.Getenv("OPEN_SURGE_XRAY")
	if binary == "" {
		t.Skip("Set OPEN_SURGE_XRAY to an installed Xray executable to run reference-peer loopback tests")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("OPEN_SURGE_XRAY must be an absolute path")
	}
	const id = "d020b883-f9cb-4abc-8c8c-d6dbf7fffc57"
	const service = "test.Service"
	private, public := xrayFixtureKey(t)
	_, wrongKey := xrayFixtureKey(t)
	var short [8]byte
	if _, err := rand.Read(short[:]); err != nil {
		t.Fatal(err)
	}
	shortID := hex.EncodeToString(short[:])
	target := xrayH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	var received atomic.Int32
	origin := xrayH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "expected h2 over TLS 1.3", http.StatusBadRequest)
			return
		}
		received.Add(1)
		fmt.Fprint(w, "origin "+r.URL.Path)
	}))
	xrayUDPEcho(t, origin.Listener.Addr().String())
	certDir := t.TempDir()
	deviceTestIdentities(t, certDir)
	certFile, keyFile := filepath.Join(certDir, "server.pem"), filepath.Join(certDir, "server.key")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0]))

	for _, tc := range []struct {
		name, kind, transport string
		reality               bool
	}{
		{"reality-tcp-vision", "vless", "tcp", true},
		{"grpc", "vless", "grpc", false},
		{"grpc-reality", "vless", "grpc", true},
		{"vmess-grpc-hosts", "vmess", "grpc", false},
		{"trojan-tls-grpc", "trojan", "grpc", false},
		{"xhttp-reality-stream-one", "vless", "xhttp", true},
		{"httpupgrade", "vless", "httpupgrade", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pids := xrayFixtureLauncher(t, binary)
			address := freeForwardAddress(t)
			_, portText, _ := net.SplitHostPort(address)
			port, _ := strconv.Atoi(portText)
			client := map[string]any{"id": id}
			stream := map[string]any{"network": tc.transport, "security": "none"}
			proxy := map[string]any{"name": "peer", "type": tc.kind, "server": "127.0.0.1", "port": port, "uuid": id, "udp": true}
			if tc.kind == "vmess" {
				proxy["server"] = "xray-peer.interop.test"
				proxy["ip-version"] = "v4-only"
			}
			if tc.kind == "trojan" {
				client = map[string]any{"password": id}
				delete(proxy, "uuid")
				proxy["password"], proxy["tls"], proxy["servername"], proxy["tls-cert-sha256"] = id, true, "server.test", pin
				stream["security"] = "tls"
				stream["tlsSettings"] = map[string]any{
					"alpn": []string{"h2"}, "minVersion": "1.3",
					"certificates": []any{map[string]string{"certificateFile": certFile, "keyFile": keyFile}},
				}
			}
			switch tc.transport {
			case "grpc":
				stream["grpcSettings"] = map[string]any{"serviceName": service}
				proxy["transport"], proxy["grpc-service-name"] = "grpc", service
			case "xhttp":
				stream["xhttpSettings"] = map[string]any{"path": "/test-xhttp", "mode": "stream-one"}
				proxy["transport"], proxy["http-transport-path"], proxy["xhttp-mode"] = "xhttp", "/test-xhttp", "stream-one"
			case "httpupgrade":
				stream["httpupgradeSettings"] = map[string]any{"path": "/test-upgrade"}
				proxy["transport"], proxy["http-transport-path"] = "httpupgrade", "/test-upgrade"
			case "tcp":
				client["flow"], proxy["flow"] = "xtls-rprx-vision", "xtls-rprx-vision"
			}
			if tc.reality {
				stream["security"] = "reality"
				stream["realitySettings"] = map[string]any{
					"target": target.Listener.Addr().String(), "serverNames": []string{"localhost"},
					"privateKey": private, "shortIds": []string{shortID},
				}
				proxy["tls"], proxy["servername"], proxy["client-fingerprint"] = true, "localhost", "chrome"
				proxy["reality-public-key"], proxy["reality-short-id"] = public, shortID
			}
			settings := map[string]any{"clients": []any{client}}
			if tc.kind == "vless" {
				settings["decryption"] = "none"
			}
			startXrayPeer(t, binary, map[string]any{
				"log": map[string]string{"loglevel": "warning"},
				"inbounds": []any{map[string]any{
					"listen": "127.0.0.1", "port": port, "protocol": tc.kind,
					"settings": settings, "streamSettings": stream,
				}},
				// Only this peer redirects the closed port in the requested URL to the HTTPS origin.
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]string{"redirect": origin.Listener.Addr().String()}}},
			}, address)
			profile := func() map[string]any {
				return map[string]any{
					"proxies": []any{proxy}, "rules": []string{"MATCH,peer"},
					"hosts": map[string]string{"xray-peer.interop.test": "::1,127.0.0.1"},
				}
			}
			config := func() *CoreConfig { return routingFixture(t, profile()) }
			rt, err := newRuntime(config(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(rt.Close)
			get := func(path string) (string, error) {
				transport := &http.Transport{
					DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						return rt.Dial(ctx, network, address, "")
					},
					TLSClientConfig:   origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone(),
					ForceAttemptHTTP2: true, DisableKeepAlives: true,
				}
				defer transport.CloseIdleConnections()
				c := &http.Client{Transport: transport, Timeout: 12 * time.Second}
				u := url.URL{Scheme: "https", Host: "127.0.0.1:1", Path: path}
				resp, err := c.Get(u.String())
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				return string(body), err
			}
			if out, err := get("/first"); err != nil || out != "origin /first" {
				t.Fatalf("initial route: body %q, error %v", out, err)
			}
			t.Run("udp", func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()
				conn, err := rt.Dial(ctx, "udp", "127.0.0.1:1", "")
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				deadline, _ := ctx.Deadline()
				if err := conn.SetDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				for _, request := range [][]byte{[]byte(tc.name), bytes.Repeat([]byte{0, 255, 16}, 512)} {
					if n, err := conn.Write(request); err != nil || n != len(request) {
						t.Fatalf("UDP write %d/%d: %v", n, len(request), err)
					}
					var reply [2048]byte
					n, err := conn.Read(reply[:])
					if err != nil || !bytes.Equal(reply[:n], append([]byte("udp-origin "), request...)) {
						t.Fatalf("UDP origin reply size %d for %d-byte request: %v", n, len(request), err)
					}
				}
			})
			firstPIDs := pids()
			if tc.reality || tc.kind == "trojan" {
				before := received.Load()
				field, wrong := "reality-public-key", wrongKey
				if tc.kind == "trojan" {
					field, wrong = "tls-cert-sha256", strings.Repeat("0", 64)
				}
				correct := proxy[field]
				proxy[field] = wrong
				if err := rt.reload(config()); err != nil {
					t.Fatal(err)
				}
				waitXrayHelpers(t, firstPIDs)
				if got, err := get("/wrong-key"); err == nil || received.Load() != before {
					t.Fatalf("wrong %s reached origin: body %q error %v", field, got, err)
				}
				proxy[field] = correct
			}
			old := pids()
			if err := rt.reload(config()); err != nil {
				t.Fatal(err)
			}
			waitXrayHelpers(t, old)
			if out, err := get("/reloaded"); err != nil || out != "origin /reloaded" {
				t.Fatalf("reloaded route: body %q, error %v", out, err)
			}
			rt.Close()
			waitXrayHelpers(t, pids())
			if binary := os.Getenv("OPEN_SURGE_TEST_CORE"); binary != "" {
				t.Run("built-core-explicit-proxy", func(t *testing.T) { checkXrayCoreProcess(t, binary, profile(), origin) })
			}
		})
	}
}
