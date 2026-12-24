package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/noisysockets/netstack/pkg/tcpip"
	"github.com/noisysockets/netstack/pkg/tcpip/adapters/gonet"
	"github.com/noisysockets/netstack/pkg/tcpip/network/ipv4"
	"github.com/noisysockets/netstack/pkg/tcpip/stack"
)

// Client and gateway use independent IP stacks and exchange all packets
// through the deployed Unix socket. The chosen egress only accepts the
// documentation address and sends payloads to actual loopback echo services.
func TestPacketGatewayRoutesRawIPv4TCPAndUDP(t *testing.T) {
	tcpEcho, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEcho.Close()
	go func() {
		c, e := tcpEcho.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	udpEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, peer, e := udpEcho.ReadFrom(b)
			if e != nil {
				return
			}
			udpEcho.WriteTo(b[:n], peer)
		}
	}()
	fixture := mixedFixture(t, func(ctx context.Context, network, address, source string) (net.Conn, error) {
		if address != "198.51.100.20:12345" {
			return nil, errors.New("unknown test destination")
		}
		actual := tcpEcho.Addr().String()
		if network == "udp" {
			actual = udpEcho.LocalAddr().String()
		}
		return directTestDial(ctx, network, actual, source)
	}).(*net.TCPAddr)
	cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{{Name: "LoopbackPeer", Type: "socks5", Server: "127.0.0.1", Port: fixture.Port, UDP: true}}, "rules": []string{"IP-CIDR,198.51.100.20/32,LoopbackPeer", "MATCH,REJECT"}})
	rt, err := newRuntime(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if err = rt.startPackets(); err != nil {
		t.Fatal(err)
	}
	path := rt.packets.status()["path"].(string)
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil || dir.Mode().Perm() != 0700 {
		t.Fatal("packet directory permissions", dir, err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	client, link, err := newIPLink()
	if err != nil {
		t.Fatal(err)
	}
	virtualIP := tcpip.AddrFrom4(acquirePacketLease(t, c).As4())
	if err := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: virtualIP.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	written, read := make(chan struct{}), make(chan struct{})
	go func() { defer close(written); writePackets(ctx, c, link) }()
	go func() {
		defer close(read)
		for readIP(c, link, nil) == nil {
		}
	}()
	defer func() {
		cancel()
		c.Close()
		<-written
		<-read
		client.Close()
		client.Wait()
		link.Close()
	}()
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{198, 51, 100, 20}), Port: 12345}
	for _, network := range []string{"tcp", "udp"} {
		var stream net.Conn
		if network == "tcp" {
			stream, err = gonet.DialContextTCP(ctx, client, dst, ipv4.ProtocolNumber)
		} else {
			stream, err = gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
		}
		if err != nil {
			t.Fatal(network, err)
		}
		stream.SetDeadline(time.Now().Add(4 * time.Second))
		payload := []byte("IPv4 " + network + " routed echo")
		if _, err = stream.Write(payload); err != nil {
			t.Fatal(network, err)
		}
		got := make([]byte, len(payload))
		if _, err = io.ReadFull(stream, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatal(network, string(got), err)
		}
		stream.Close()
	}
	rt.packets.close(false)
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still exists: %v", err)
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if len(rt.recent) != 2 {
		t.Fatalf("archived %d, active %d", len(rt.recent), len(rt.active))
	}
	for _, record := range rt.recent {
		meta := record.object()["metadata"].(object)
		if meta["sourceIP"] != "192.0.2.42" || meta["host"] != "198.51.100.20" || meta["type"] != "IP Gateway" {
			t.Fatal(meta)
		}
	}
}

// Independent client: assemble BOOTP and options, inspect the offered router,
// then select the lease before bringing the client stack up.
func acquirePacketLease(t *testing.T, c net.Conn) netip.Addr {
	t.Helper()
	zero := netip.MustParseAddr("0.0.0.0")
	broadcast := netip.MustParseAddr("255.255.255.255")
	var got netip.Addr
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.SetDeadline(time.Time{})
	for _, kind := range []byte{1, 3} {
		req := make([]byte, 240)
		copy(req, []byte{1, 1, 6, 0, 0, 0, 0, 7})
		copy(req[28:], []byte{2, 0, 0, 0, 4, 2})
		copy(req[236:], []byte{99, 130, 83, 99})
		req = append(req, 53, 1, kind, 50, 4, 192, 0, 2, 42)
		if kind == 3 {
			req = append(req, 54, 4, 192, 0, 2, 1)
		}
		req = append(req, 255)
		if _, err := c.Write(appendFrame(udp4Packet(zero, broadcast, 68, 67, req))); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, frame); err != nil {
			t.Fatal(err)
		}
		if len(frame) < 268 || frame[28] != 2 {
			t.Fatal("missing DHCP reply")
		}
		wire := frame[28:]
		got = netip.AddrFrom4([4]byte(wire[16:20]))
		if got.String() != "192.0.2.42" || wire[242] != map[byte]byte{1: 2, 3: 5}[kind] || !bytes.Contains(wire[240:], []byte{3, 4, 192, 0, 2, 1}) {
			t.Fatalf("unexpected DHCP reply %v %x", got, wire[240:])
		}
	}
	return got
}

// The inherited utun path is tested with a nonblocking datagram socket pair.
// There are no route changes and no Darwin kernel control socket is opened.
func TestPacketBridgeDarwinAddressFamilyFraming(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = unix.SetNonblock(pair[0], true); err != nil {
		t.Fatal(err)
	}
	if err = unix.SetNonblock(pair[1], true); err != nil {
		t.Fatal(err)
	}
	tunnel := os.NewFile(uintptr(pair[0]), "test-tunnel")
	peer := os.NewFile(uintptr(pair[1]), "test-peer")
	defer peer.Close()
	client, server := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- bridgePacketIO(ctx, tunnel, server) }()
	peer.SetDeadline(time.Now().Add(2 * time.Second))
	client.SetDeadline(time.Now().Add(2 * time.Second))
	b := udp4Packet(netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("198.51.100.12"), 40000, 53, []byte("wire"))
	frame := make([]byte, 4)
	binary.BigEndian.PutUint32(frame, unix.AF_INET)
	frame = append(frame, b...)
	if _, err = peer.Write(frame); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(b)+2)
	if _, err = io.ReadFull(client, out); err != nil || !bytes.Equal(out, appendFrame(b)) {
		t.Fatal("from tunnel", err)
	}
	if _, err = client.Write(out); err != nil {
		t.Fatal(err)
	}
	out = make([]byte, 4+len(b))
	if _, err = peer.Read(out); err != nil || !bytes.Equal(out, frame) {
		t.Fatal("to tunnel", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bridge did not stop")
	}
}

func TestGatewayUDPClassifiesBeforeWrite(t *testing.T) {
	for _, warm := range []bool{false, true} {
		t.Run(map[bool]string{false: "first", true: "after-udp"}[warm], func(t *testing.T) {
			client, app := net.Pipe()
			defer app.Close()
			defer client.Close()
			app.SetDeadline(time.Now().Add(2 * time.Second))
			upstream, sink := net.Pipe()
			defer sink.Close()
			seen := make(chan string, 3)
			p := packetFlows{dial: func(ctx context.Context, _, _, _ string) (net.Conn, error) {
				proto := routeProtocol(ctx)
				seen <- proto
				if proto == "QUIC" {
					return nil, errors.New("blocked")
				}
				return upstream, nil
			}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); p.forwardUDP(ctx, client, "192.0.2.1:443", "127.0.0.1:12345") }()
			if warm {
				mustWrite(t, app, []byte("plain"))
				if got := awaitUDPEvent(t, seen); got != "UDP" {
					t.Fatal(got)
				}
				sink.SetReadDeadline(time.Now().Add(2 * time.Second))
				if string(exact(t, sink, 5)) != "plain" {
					t.Fatal("ordinary UDP lost")
				}
			}
			mustWrite(t, app, []byte(quicTestHeader))
			if got := awaitUDPEvent(t, seen); got != "QUIC" {
				t.Fatal(got)
			}
			awaitUDPEvent(t, done)
		})
	}
}
