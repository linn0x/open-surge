package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// Use real routing, with a pipe at the transport boundary so the test can
// hold a dial across an update and observe exactly which endpoints close.
func TestUDPProtectionLiveSwitch(t *testing.T) {
	cfg := routingFixture(t, object{"rules": []string{"DOMAIN,allow.test,DIRECT", "MATCH,DIRECT"}})
	rt, err := newRuntime(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	plan := func(network, address string) *dialPlan {
		p, err := rt.planDial(context.Background(), network, address, "127.0.0.1:12345")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	publish := func(p *dialPlan) (*flow, error) {
		defer p.done()
		local, peer := net.Pipe()
		t.Cleanup(func() { peer.Close() })
		return p.track(local, nil)
	}
	connect := func(network, address string) *flow {
		f, err := publish(plan(network, address))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	tcp := connect("tcp", "allow.test:443")
	explicit := connect("udp", "allow.test:443")
	fallback := connect("udp", "192.0.2.1:8443")
	late := plan("udp", "192.0.2.2:443")
	if rt.switchUDPProtection("invalid") || !rt.switchUDPProtection("guarded") {
		late.done()
		t.Fatal("invalid switch result")
	}
	if _, err := publish(late); !errors.Is(err, net.ErrClosed) {
		t.Fatal("admitted old direct dial", err)
	}
	assertOpen := func(f *flow, expected bool) {
		t.Helper()
		if open := f.SetDeadline(time.Time{}) == nil; open != expected {
			t.Fatalf("flow %s open=%t, want %t", f.id, open, expected)
		}
	}
	assertOpen(fallback, false)
	assertOpen(explicit, true)
	assertOpen(tcp, true)
	if !rt.switchUDPProtection("strict") {
		t.Fatal("strict")
	}
	assertOpen(explicit, false)
	assertOpen(tcp, true)
	other := connect("udp", "192.0.2.1:8443")
	if !rt.switchUDPProtection("rules") {
		t.Fatal("rules")
	}
	assertOpen(other, true)
	assertOpen(tcp, true)
}

func TestUDPProtectionDrainBlockedWrite(t *testing.T) {
	rt, err := newRuntime(routingFixture(t, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	p, err := rt.planDial(context.Background(), "udp", "192.0.2.1:443", "127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}
	local, peer := net.Pipe()
	defer peer.Close()
	entered := make(chan struct{})
	f, err := p.track(&controlledUDPConn{Conn: local, closed: make(chan struct{}), writePacket: func(b []byte) (int, error) {
		close(entered)
		return local.Write(b)
	}}, nil)
	p.done()
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { _, err := f.Write([]byte("pending")); result <- err }()
	awaitUDPEvent(t, entered)
	done := make(chan bool, 1)
	go func() { done <- rt.switchUDPProtection("strict") }()
	if !awaitUDPEvent(t, done) || awaitUDPEvent(t, result) == nil {
		t.Fatal("unprotected write")
	}
	if _, err := f.Write([]byte("after")); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
