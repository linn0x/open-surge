//go:build darwin && cgo

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Give libproc an actual, independent client process. Idle Unix sockets make
// the position of its TCP descriptors reproducible without background traffic.
func TestProcessOwnerChild(t *testing.T) {
	address := os.Getenv("OPENSURGE_TEST_PROCESS_OWNER_ADDRESS")
	if address == "" {
		return
	}
	n, err := strconv.Atoi(os.Getenv("OPENSURGE_TEST_PROCESS_OWNER_FDS"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
	}
	first, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := net.Dial("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	var command [1]byte
	if _, err := io.ReadFull(os.Stdin, command[:]); err == nil && command[0] == 'R' {
		// Keep the second socket open, and leave exactly the first FD free.
		first.Close()
		replacement, err := net.Dial("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		defer replacement.Close()
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

type processOwnerClient struct {
	first, second *net.TCPAddr
	peer          int
	executable    string
	listener      *net.TCPListener
	commands      io.Writer
}

func processOwnerFixture(t testing.TB, unrelated int) (*net.TCPAddr, *net.TCPAddr, int, string) {
	t.Helper()
	client := openProcessOwnerClient(t, unrelated)
	return client.first, client.second, client.peer, client.executable
}

func openProcessOwnerClient(t testing.TB, unrelated int) processOwnerClient {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessOwnerChild$")
	cmd.Env = append(os.Environ(), "OPENSURGE_TEST_PROCESS_OWNER_ADDRESS="+listener.Addr().String(), fmt.Sprintf("OPENSURGE_TEST_PROCESS_OWNER_FDS=%d", unrelated))
	cmd.Stderr = os.Stderr
	lifetime, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		lifetime.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("owner fixture: %v", err)
		}
	})
	_ = listener.SetDeadline(time.Now().Add(5 * time.Second))
	client := func() *net.TCPAddr {
		c, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.RemoteAddr().(*net.TCPAddr)
	}
	first, second := client(), client()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return processOwnerClient{first, second, listener.Addr().(*net.TCPAddr).Port, path, listener, lifetime}
}

func TestProcessOwnerRecycledDescriptor(t *testing.T) {
	client := openProcessOwnerClient(t, 16)
	lookup := func(addr *net.TCPAddr) uint64 {
		t.Helper()
		// The caller has never observed this endpoint. The only useful
		// hint will be the previous process descriptor.
		socketHints[uint8(addr.Port^client.peer)].Store(nil)
		if got := localProcess("tcp", "127.0.0.1", addr.Port, client.peer); got != client.executable {
			t.Fatal(got)
		}
		item := socketHints[uint8(addr.Port^client.peer)].Load()
		if item == nil || item.owner != lastSocketOwner.Load() {
			t.Fatal("new tuple did not record its verified descriptor")
		}
		return item.owner
	}
	first := lookup(client.first)
	if _, err := client.commands.Write([]byte("R")); err != nil {
		t.Fatal(err)
	}
	if err := client.listener.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := client.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	next := conn.RemoteAddr().(*net.TCPAddr)
	if next.Port == client.first.Port {
		t.Fatal("fixture did not create a fresh source tuple")
	}
	if now := lookup(next); now != first {
		t.Fatalf("expected the client to recycle FD %d, got %d", uint32(first), uint32(now))
	}
	// A cold lookup that follows a different live FD must still find the
	// correct descriptor. The executable path is the same for both.
	second := lookup(client.second)
	if second == first || second>>32 != first>>32 {
		t.Fatal("expected different live FDs in the same process")
	}
	if got := lookup(next); got != first {
		t.Fatal("stale previous descriptor was accepted")
	}
}

func TestLocalProcessUsesLiveSocket(t *testing.T) {
	first, second, peer, expected := processOwnerFixture(t, 16)
	for _, address := range []*net.TCPAddr{first, first, second, second, first} {
		if got := localProcess("tcp", "127.0.0.1", address.Port, peer); got != expected {
			t.Fatalf("%s: got %q, want %q", address, got, expected)
		}
	}
	// Simulate a stale cached descriptor in the right PID. The second
	// descriptor is live but belongs to a different TCP tuple.
	localProcess("tcp", "127.0.0.1", second.Port, peer)
	secondHint := socketHints[uint8(second.Port^peer)].Load()
	localProcess("tcp", "127.0.0.1", first.Port, peer)
	firstSlot := &socketHints[uint8(first.Port^peer)]
	firstHint := firstSlot.Load()
	if firstHint == nil || secondHint == nil || firstHint.owner == secondHint.owner {
		t.Fatal("expected two separate socket descriptors")
	}
	firstSlot.Store(&processHint{tuple: firstHint.tuple, owner: secondHint.owner})
	if got := localProcess("tcp", "127.0.0.1", first.Port, peer); got != expected || firstSlot.Load().owner != firstHint.owner {
		t.Fatalf("stale descriptor did not recover the live owner: %q", got)
	}
	// A closed descriptor can leave a hint outside the current socket range.
	// The fallback must still search all live descriptors in either direction.
	for _, staleFD := range []uint32{0, 0x7fffffff} {
		firstSlot.Store(&processHint{tuple: firstHint.tuple, owner: firstHint.owner&0xffffffff00000000 | uint64(staleFD)})
		if got := localProcess("tcp", "127.0.0.1", first.Port, peer); got != expected || firstSlot.Load().owner != firstHint.owner {
			t.Fatalf("out-of-range descriptor %d did not recover the live owner: %q", staleFD, got)
		}
	}
	// TCP port zero is never the peer of an established client connection.
	badSlot := &socketHints[uint8(first.Port)]
	badSlot.Store(&processHint{tuple: uint64(first.Port) << 16, owner: firstHint.owner})
	if got := localProcess("tcp", "127.0.0.1", first.Port, 0); got != "" {
		t.Fatalf("attributed non-matching peer to %q", got)
	}
	if got := localProcess("tcp", "192.0.2.1", first.Port, peer); got != "" {
		t.Fatalf("attributed remote source to %q", got)
	}
}

func TestProcessMetadataAndRuleUseSameOwner(t *testing.T) {
	first, second, peer, expected := processOwnerFixture(t, 16)
	cfg := routingFixture(t, map[string]any{"rules": []string{"PROCESS-NAME," + filepath.Base(expected) + ",REJECT", "MATCH,REJECT"}})
	cfg.MixedPort = peer
	r, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for i, inbound := range []string{"HTTP", "SOCKS5", "CONNECT"} {
		client := []*net.TCPAddr{first, second, first}[i]
		ctx := context.WithValue(context.Background(), inboundKey{}, inbound)
		conn, err := r.Dial(ctx, "tcp", "example.test:443", client.String())
		if err == nil {
			conn.Close()
			t.Fatal("process rule did not reject")
		}
		r.mu.RLock()
		last := r.recent[len(r.recent)-1].object()
		hits := r.ruleHits[0]
		r.mu.RUnlock()
		meta := last["metadata"].(object)
		if hits != uint64(i+1) || last["rulePayload"] != filepath.Base(expected) || meta["process"] != expected || meta["type"] != inbound {
			t.Fatalf("rule and recorded process disagree: hits=%d record=%v", hits, last)
		}
	}
}

func BenchmarkLocalProcessOwner(b *testing.B) {
	for _, n := range []int{0, 64} {
		b.Run(fmt.Sprintf("sockets=%d", n), func(b *testing.B) {
			first, second, peer, expected := processOwnerFixture(b, n)
			for _, tc := range []struct {
				name  string
				ports [2]int
			}{
				{"same", [2]int{first.Port, first.Port}},
				{"alternating", [2]int{first.Port, second.Port}},
			} {
				b.Run(tc.name, func(b *testing.B) {
					if got := localProcess("tcp", "127.0.0.1", tc.ports[0], peer); got != expected {
						b.Fatalf("owner=%q, want %q", got, expected)
					}
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if got := localProcess("tcp", "127.0.0.1", tc.ports[i&1], peer); got != expected {
							b.Fatal(got)
						}
					}
				})
			}
		})
	}
}

// Model a new source port while keeping libproc calls and FD ownership real.
// Clearing the exact tuple slot forces the cold-tuple path on every sample.
func BenchmarkLocalProcessColdTuple(b *testing.B) {
	for _, n := range []int{0, 64} {
		b.Run(fmt.Sprintf("sockets=%d", n), func(b *testing.B) {
			first, second, peer, expected := processOwnerFixture(b, n)
			for _, tc := range []struct {
				name  string
				ports [2]int
			}{
				{"reused-FD", [2]int{first.Port, first.Port}},
				{"different-FD", [2]int{first.Port, second.Port}},
			} {
				b.Run(tc.name, func(b *testing.B) {
					if got := localProcess("tcp", "127.0.0.1", tc.ports[0], peer); got != expected {
						b.Fatal(got)
					}
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						port := tc.ports[i&1]
						socketHints[uint8(port^peer)].Store(nil)
						if got := localProcess("tcp", "127.0.0.1", port, peer); got != expected {
							b.Fatal(got)
						}
					}
				})
			}
		})
	}
}
