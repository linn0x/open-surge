package splitroute

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

type fakeRoutes struct {
	routes           map[netip.Addr]string
	tunnel, wire     *os.File
	opens, rollbacks int
	entered, wait    chan struct{}
	fail             netip.Addr
}

func newFake(t *testing.T) *fakeRoutes {
	t.Helper()
	fd, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range fd {
		if e := unix.SetNonblock(i, true); e != nil {
			t.Fatal(e)
		}
	}
	f := &fakeRoutes{routes: map[netip.Addr]string{}, tunnel: os.NewFile(uintptr(fd[0]), "mock-utun"), wire: os.NewFile(uintptr(fd[1]), "mock-app")}
	t.Cleanup(func() { f.tunnel.Close(); f.wire.Close() })
	return f
}
func (f *fakeRoutes) Open(ctx context.Context, p Plan) (Tunnel, error) {
	f.opens++
	return Tunnel{File: f.tunnel, Name: "utun99", Local: netip.MustParseAddr("198.18.0.1")}, nil
}
func (f *fakeRoutes) Configure(context.Context, Tunnel) error { return nil }
func (f *fakeRoutes) AddHost(ctx context.Context, t Tunnel, ip netip.Addr) error {
	if f.entered != nil {
		close(f.entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.wait:
		}
		f.entered = nil
	}
	if f.fail == ip || f.routes[ip] != "" {
		return errors.New("route collision")
	}
	f.routes[ip] = t.Name
	return nil
}
func (f *fakeRoutes) Detach(t Tunnel) error {
	f.rollbacks++
	t.File.Close()
	for ip, owner := range f.routes {
		if owner == t.Name {
			delete(f.routes, ip)
		}
	}
	return nil
}
func testPlan(t *testing.T) Plan {
	t.Helper()
	p, e := Parse([]string{"203.0.113.4", "203.0.113.5"}, "en0")
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestRollbackPreservesExistingAndReplacedRoutes(t *testing.T) {
	p := testPlan(t)
	f := newFake(t)
	f.routes[p.Targets[1]] = "previous"
	a, b := net.Pipe()
	defer b.Close()
	if e := Run(context.Background(), p, f, a); e == nil {
		t.Fatal("accepted conflict")
	}
	if len(f.routes) != 1 || f.routes[p.Targets[1]] != "previous" || f.rollbacks != 1 {
		t.Fatal(f.routes)
	}
}
func TestRevocationCancelsInstallBeforeReady(t *testing.T) {
	p := testPlan(t)
	f := newFake(t)
	entered := make(chan struct{})
	f.entered = entered
	f.wait = make(chan struct{})
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), p, f, a) }()
	<-entered
	b.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("peer loss left route installation running")
	}
	if f.rollbacks != 1 || len(f.routes) != 0 {
		t.Fatal(f.routes)
	}
}
func frame(local, host netip.Addr, out bool, protocol byte) []byte {
	size := 40
	if protocol == 17 {
		size = 28
	}
	wire := make([]byte, size+4)
	if protocol == 17 {
		binary.BigEndian.PutUint16(wire[28:30], 8)
	} else {
		wire[36] = 0x50
	}
	binary.BigEndian.PutUint32(wire[:4], 2)
	wire[4] = 0x45
	binary.BigEndian.PutUint16(wire[6:8], uint16(size))
	wire[13] = protocol
	if !out {
		local, host = host, local
	}
	copy(wire[16:20], local.AsSlice())
	copy(wire[20:24], host.AsSlice())
	return wire
}
func TestSelectedPacketsAndRestoration(t *testing.T) {
	p := testPlan(t)
	f := newFake(t)
	a, b := net.Pipe()
	defer b.Close()
	b.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), p, f, a) }()
	var hello []byte
	for len(hello) < 80 {
		var x [1]byte
		if _, e := io.ReadFull(b, x[:]); e != nil {
			t.Fatal(e)
		}
		if x[0] == '\n' {
			break
		}
		hello = append(hello, x[0])
	}
	name, local, e := ParseHello(string(hello))
	if e != nil || name != "utun99" {
		t.Fatal(string(hello), e)
	}
	if _, e = b.Write([]byte{'A'}); e != nil {
		t.Fatal(e)
	}
	for _, proto := range []byte{6, 17} {
		good := frame(local, p.Targets[0], true, proto)
		outside := frame(local, netip.MustParseAddr("198.51.100.99"), true, proto)
		f.wire.Write(outside)
		f.wire.Write(good)
		got := make([]byte, len(good)-2)
		if _, e = io.ReadFull(b, got); e != nil || int(binary.BigEndian.Uint16(got[:2])) != len(good)-4 || !bytes.Equal(got[2:], good[4:]) {
			t.Fatal("outbound", e, got)
		}
		response := frame(local, p.Targets[0], false, proto)
		for _, wire := range [][]byte{frame(local, netip.MustParseAddr("198.51.100.99"), false, proto), response} {
			if _, e = b.Write(append([]byte{0, byte(len(wire) - 4)}, wire[4:]...)); e != nil {
				t.Fatal(e)
			}
		}
		f.wire.SetReadDeadline(time.Now().Add(time.Second))
		wire := make([]byte, len(response))
		if _, e = f.wire.Read(wire); e != nil || !bytes.Equal(wire, response) {
			t.Fatal("inbound", e, wire)
		}
	}
	// A separately replaced route belongs to the new administrator, even if it
	// has the same target address as our original route.
	f.routes[p.Targets[0]] = "new administrator"
	b.Close()
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if len(f.routes) != 1 || f.routes[p.Targets[0]] != "new administrator" || f.rollbacks != 1 {
		t.Fatal(f.routes)
	}
}
func TestProofBindsSessionTargetPolicyAndInterface(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	a := Approval{Session: "new", Policy: "DIRECT", Egress: "en0", Hosts: []string{"203.0.113.12"}}
	other := a
	other.Hosts = []string{"203.0.113.13"}
	for _, b := range []Approval{a, other, {Session: "old", Policy: a.Policy, Egress: a.Egress, Hosts: a.Hosts}, {Session: a.Session, Policy: "changed", Egress: a.Egress, Hosts: a.Hosts}, {Session: a.Session, Policy: a.Policy, Egress: "en1", Hosts: a.Hosts}} {
		x, y := net.Pipe()
		server := make(chan error, 1)
		go func() { defer y.Close(); server <- AuthorizeHelper(y, a, priv) }()
		actual := VerifyCore(x, b, pub)
		x.Close()
		remote := <-server
		if (actual == nil) != (a.digest() == b.digest()) || (remote == nil) != (actual == nil) {
			t.Fatal(b, actual, remote)
		}
	}
}
func TestPlanRejectsGlobalAndLocalAddresses(t *testing.T) {
	for _, arg := range []string{"0.0.0.0/0", "127.0.0.1", "::1", "example.org", "::ffff:203.0.113.2", "192.168.1.0/24", "224.0.0.1", "255.255.255.255"} {
		if _, e := Parse([]string{arg}, "en0"); e == nil {
			t.Fatal(arg)
		}
	}
	if _, e := Parse([]string{"203.0.113.1", "203.0.113.1"}, "en0"); e == nil {
		t.Fatal("duplicate")
	}
}

func TestPacketScopeRejectsOptionsFragmentsAndWrongBounds(t *testing.T) {
	p := testPlan(t)
	local := netip.MustParseAddr("198.18.0.1")
	for _, mutate := range []func([]byte){
		func(b []byte) { b[0] = 0x46 }, func(b []byte) { b[6] = 0x20 }, func(b []byte) { b[7] = 1 }, func(b []byte) { b[3]++ }, func(b []byte) { b[9] = 1 }, func(b []byte) { b[32] = 0 }, func(b []byte) { b[16] = 127 },
	} {
		b := frame(local, p.Targets[0], false, 6)[4:]
		mutate(b)
		if allowed(b, local, p, false) {
			t.Fatal(b)
		}
	}
}
