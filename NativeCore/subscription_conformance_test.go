package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	matrixHost = "node.example.test"
	matrixID   = "13e02f57-8ccc-41ca-87a1-002645a270df"
	matrixPort = 8443
)

// Inputs in each dialect and expected Xray fields are declared separately.
// In particular the golden values do not call the adapter's normalizers.
type vlessSecurityCase struct {
	name, mode string
	query      map[string]string
	clash      map[string]any
	expected   map[string]any
}

type vlessCarrierCase struct {
	network, service, authority, flow string
	multi                             bool
}

func TestSubscriptionVLESSConformance(t *testing.T) {
	key := bytes.Repeat([]byte{0xfb}, 32)
	encodedKey := base64.StdEncoding.EncodeToString(key)
	canonicalKey := base64.RawURLEncoding.EncodeToString(key)
	colonPin := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	security := []vlessSecurityCase{
		{name: "clear", mode: "none"},
		{name: "tls-default", mode: "tls", clash: map[string]any{"tls": true},
			expected: map[string]any{"serverName": matrixHost}},
		{name: "tls-pinned", mode: "tls",
			query:    map[string]string{"sni": "cert.example.test", "fp": "FIREFOX", "pcs": colonPin, "alpn": "h2,http/1.1"},
			clash:    map[string]any{"tls": true, "servername": "cert.example.test", "client-fingerprint": "FIREFOX", "fingerprint": colonPin, "alpn": []string{"h2", "http/1.1"}},
			expected: map[string]any{"serverName": "cert.example.test", "fingerprint": "firefox", "pinnedPeerCertSha256": strings.Repeat("ab", 32), "alpn": []string{"h2", "http/1.1"}}},
		{name: "reality-default", mode: "reality", query: map[string]string{"pbk": encodedKey},
			clash:    map[string]any{"tls": true, "reality-opts": map[string]any{"public-key": encodedKey}},
			expected: map[string]any{"publicKey": canonicalKey, "serverName": matrixHost, "fingerprint": "chrome", "shortId": "", "spiderX": "/"}},
		{name: "reality-explicit", mode: "reality",
			query: map[string]string{"sni": "cert.example.test", "fp": "safari", "pbk": encodedKey, "sid": "00ab", "spx": "/api?r=a,b"},
			clash: map[string]any{"tls": true, "servername": "cert.example.test", "client-fingerprint": "safari",
				"reality-opts": map[string]any{"public-key": encodedKey, "short-id": "00ab", "spider-x": "/api?r=a,b"}},
			expected: map[string]any{"publicKey": canonicalKey, "serverName": "cert.example.test", "fingerprint": "safari", "shortId": "00ab", "spiderX": "/api?r=a,b"}},
	}
	var grpc []vlessCarrierCase
	for _, service := range []string{"", "region,west"} {
		for _, authority := range []string{"", "rpc.example.test:444"} {
			for _, multi := range []bool{false, true} {
				grpc = append(grpc, vlessCarrierCase{network: "grpc", service: service, authority: authority, multi: multi})
			}
		}
	}

	var rows []string
	expected := make(map[string]map[string]any)
	for _, sec := range security {
		carriers := grpc
		if sec.mode == "reality" {
			carriers = append([]vlessCarrierCase{}, grpc...)
			for _, flow := range []string{"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"} {
				carriers = append(carriers, vlessCarrierCase{network: "tcp", flow: flow})
			}
		}
		for ci, carrier := range carriers {
			for _, format := range []string{"uri", "clash"} {
				name := fmt.Sprintf("%s-%s-%s-%d", format, sec.name, carrier.network, ci)
				input := vlessSubscriptionInput(t, format, name, sec, carrier)
				result := convertedSubscription(t, input)
				if len(result.Warnings) != 0 || len(result.Lines) != 1 {
					t.Fatalf("%s: conversion: %v, %d nodes", name, result.Warnings, len(result.Lines))
				}
				want := vlessExpectedOutbound(sec, carrier)
				rows = append(rows, result.Lines[0])
				expected[name] = want
				t.Run(name, func(t *testing.T) {
					p := vlessPolicyFromSource(t, format, input)
					checkVLESSOutbound(t, p, want)
				})
			}
		}
	}
	if len(rows) != 92 {
		t.Fatalf("expected 92 converted rows, got %d", len(rows))
	}
	t.Run("SwiftProfileRoundTrip", func(t *testing.T) {
		checkVLESSProfileRoundTrip(t, rows, expected)
	})
}

func vlessSubscriptionInput(t *testing.T, format, name string, sec vlessSecurityCase, c vlessCarrierCase) string {
	t.Helper()
	if format == "uri" {
		q := url.Values{"type": {c.network}, "security": {sec.mode}}
		for k, v := range sec.query {
			q.Set(k, v)
		}
		if c.network == "grpc" {
			if c.service != "" {
				q.Set("serviceName", c.service)
			}
			if c.authority != "" {
				q.Set("authority", c.authority)
			}
			if c.multi {
				q.Set("mode", "multi")
			}
		}
		if c.flow != "" {
			q.Set("flow", c.flow)
		}
		return "vless://" + matrixID + "@" + matrixHost + ":" + strconv.Itoa(matrixPort) + "?" + q.Encode() + "#" + name
	}
	node := map[string]any{"type": "vless", "name": name, "server": matrixHost, "port": matrixPort, "uuid": matrixID, "network": c.network}
	maps.Copy(node, sec.clash)
	if c.network == "grpc" {
		node["grpc-opts"] = map[string]any{"grpc-service-name": c.service, "grpc-authority": c.authority, "grpc-multi-mode": c.multi}
	}
	if c.flow != "" {
		node["flow"] = c.flow
	}
	data, err := yaml.Marshal(map[string]any{"proxies": []any{node}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func vlessPolicyFromSource(t *testing.T, format, raw string) PolicyConfig {
	t.Helper()
	var node map[string]any
	if format == "uri" {
		var err error
		node, err = decodeShareLink(raw)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		doc, err := subscriptionDocument(raw)
		if err != nil {
			t.Fatal(err)
		}
		node = doc.(map[string]any)["proxies"].([]any)[0].(map[string]any)
	}
	fields := subscriptionFields{data: node}
	fields.take("name")
	p, err := readSubscriptionPolicy(&fields, "clash")
	if err != nil {
		t.Fatal(err)
	}
	if err := fields.finish(); err != nil {
		t.Fatal(err)
	}
	return p
}

func vlessExpectedOutbound(sec vlessSecurityCase, c vlessCarrierCase) map[string]any {
	settings := map[string]any{"address": matrixHost, "port": matrixPort, "id": matrixID, "encryption": "none"}
	if c.flow != "" {
		settings["flow"] = c.flow
	}
	stream := map[string]any{"network": c.network, "security": sec.mode}
	if sec.expected != nil {
		stream[sec.mode+"Settings"] = sec.expected
	}
	if c.network == "grpc" {
		stream["grpcSettings"] = map[string]any{"serviceName": c.service, "authority": c.authority, "multiMode": c.multi}
	}
	return map[string]any{"tag": "proxy", "protocol": "vless", "settings": settings, "streamSettings": stream}
}

func checkVLESSOutbound(t *testing.T, p PolicyConfig, want map[string]any) {
	t.Helper()
	if !usesXray(p) {
		t.Fatalf("%s: did not select Xray", p.Name)
	}
	got, err := xrayOutbound(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: Xray outbound\n got %v\nwant %v", p.Name, got, want)
	}
}

// --check translates native rows using the shipping Swift parser and passes
// the complete core JSON to its validator. Capture that boundary in a private
// fixture with an empty module catalog; the real validator still runs.
func checkVLESSProfileRoundTrip(t *testing.T, rows []string, expected map[string]map[string]any) {
	t.Helper()
	helpers := os.Getenv("OPENSURGE_TEST_HELPERS")
	if helpers == "" {
		t.Skip("set OPENSURGE_TEST_HELPERS to the built app's Contents/MacOS for the Swift profile round trip")
	}
	helpers, err := filepath.Abs(helpers)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte, perm os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, perm); err != nil {
			t.Fatal(err)
		}
		return path
	}
	app, err := os.ReadFile(filepath.Join(helpers, "OpenSurge"))
	if err != nil {
		t.Fatal(err)
	}
	bin := write("OpenSurge", app, 0700)
	if runtime.GOOS == "darwin" {
		// The standalone parser fixture has no app bundle or provisioning
		// profile for the distribution executable's system-extension entitlements.
		if output, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", bin).CombinedOutput(); err != nil {
			t.Fatalf("sign standalone parser fixture: %v: %s", err, output)
		}
	}
	write("modules.json", []byte(`{"entries":[]}`), 0600)
	profile := write("matrix.conf", []byte("[Proxy]\n"+strings.Join(rows, "\n")+"\n[Rule]\nFINAL,DIRECT\n"), 0600)
	if err := os.Symlink(filepath.Join(helpers, "debug-proxy"), filepath.Join(dir, "debug-proxy")); err != nil {
		t.Fatal(err)
	}
	write("open-surge-core", []byte("#!/bin/sh\nset -eu\ncp \"$3\" \"$CAPTURE_CONFIG\"\nexec \"$REAL_CORE\" \"$@\"\n"), 0700)
	capture := filepath.Join(dir, "captured.json")
	cmd := exec.Command(bin, "--check", profile)
	cmd.Env = append(os.Environ(), "CAPTURE_CONFIG="+capture, "REAL_CORE="+filepath.Join(helpers, "open-surge-core"))
	if log, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("--check: %v: %s", err, log)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	var config struct{ Proxies []PolicyConfig }
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	remaining := maps.Clone(expected)
	for _, p := range config.Proxies {
		want, ok := remaining[p.Name]
		if !ok {
			t.Fatalf("unexpected or duplicate converted policy %q", p.Name)
		}
		checkVLESSOutbound(t, p, want)
		delete(remaining, p.Name)
	}
	if len(remaining) != 0 {
		t.Fatalf("%d converted policies did not reach the core", len(remaining))
	}
}
