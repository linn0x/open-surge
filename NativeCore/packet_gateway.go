package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net.opensurge/core/internal/dhcp"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/noisysockets/netstack/pkg/buffer"
	"github.com/noisysockets/netstack/pkg/tcpip"
	"github.com/noisysockets/netstack/pkg/tcpip/adapters/gonet"
	"github.com/noisysockets/netstack/pkg/tcpip/header"
	"github.com/noisysockets/netstack/pkg/tcpip/link/channel"
	"github.com/noisysockets/netstack/pkg/tcpip/network/ipv4"
	"github.com/noisysockets/netstack/pkg/tcpip/stack"
	"github.com/noisysockets/netstack/pkg/tcpip/transport/tcp"
	"github.com/noisysockets/netstack/pkg/tcpip/transport/udp"
	"github.com/noisysockets/netstack/pkg/waiter"
)

// An independent virtual gateway for each local VM/network integration.
// Each direction of the private Unix stream carries uint16 big-endian lengths
// followed by raw IPv4 packets. It never installs a route or opens a LAN NIC.
type packetGateway struct {
	mu       sync.Mutex
	sealed   bool
	leases   *dhcp.Virtual
	listener net.Listener
	path     string
	cancel   context.CancelFunc
	done     chan struct{}
}

func (g *packetGateway) status() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	var leases []dhcp.Lease
	if g.leases != nil {
		leases = g.leases.Leases()
	}
	return map[string]any{"path": g.path, "running": g.listener != nil, "leases": leases}
}
func (g *packetGateway) start(dial routeDial, dir string, policy func() dhcp.Policy) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sealed {
		return net.ErrClosed
	}
	if g.listener != nil {
		return errors.New("packet gateway is already running")
	}
	leases, err := dhcp.NewVirtual(dir, policy())
	if err != nil {
		return err
	}
	dir, err = os.MkdirTemp("", "opensurge-ip-")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "ipv4.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		os.Remove(dir)
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.leases = leases
	g.listener, g.path, g.cancel, g.done = l, path, cancel, make(chan struct{})
	go func(done chan struct{}) {
		defer close(done)
		defer os.RemoveAll(dir)
		var peers sync.WaitGroup
		defer peers.Wait()
		limit := make(chan struct{}, 4)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			select {
			case limit <- struct{}{}:
			default:
				c.Close()
				continue
			}
			peers.Add(1)
			go func() { defer peers.Done(); defer func() { <-limit }(); servePacketPeer(ctx, c, dial, leases, policy) }()
		}
	}(g.done)
	return nil
}
func (g *packetGateway) close(seal bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sealed = g.sealed || seal
	if g.listener == nil {
		return
	}
	g.cancel()
	g.listener.Close()
	<-g.done
	g.leases = nil
	g.listener = nil
	g.path = ""
}
func (r *Runtime) startPackets() error {
	policy := func() dhcp.Policy { r.mu.RLock(); defer r.mu.RUnlock(); return r.config.DHCP }
	return r.packets.start(r.Dial, r.stateDir, policy)
}
func (r *Runtime) registerPacketGateway(mux *http.ServeMux) {
	mux.HandleFunc("GET /gateway/packets", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, r.packets.status()) })
	mux.HandleFunc("POST /gateway/packets/start", func(w http.ResponseWriter, _ *http.Request) {
		if err := r.startPackets(); err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, r.packets.status())
	})
	mux.HandleFunc("POST /gateway/packets/stop", func(w http.ResponseWriter, _ *http.Request) {
		r.packets.close(false)
		reply(w, 200, r.packets.status())
	})
}

func newIPLink() (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	link := channel.New(256, 1500, "")
	if err := s.CreateNIC(1, link); err != nil {
		s.Close()
		link.Close()
		return nil, nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return s, link, nil
}
func writeIP(w io.Writer, pkt *stack.PacketBuffer) error {
	v := pkt.ToView()
	defer v.Release()
	if v.Size() < 20 || v.Size() > 65535 {
		return errors.New("bad IPv4 packet length")
	}
	_, err := w.Write(appendFrame(v.AsSlice()))
	return err
}

type interceptIP func([]byte) (bool, error)

func readIP(r io.Reader, link *channel.Endpoint, intercept interceptIP) error {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(prefix[:]))
	if n < 20 {
		return errors.New("invalid packet length")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if b[0]>>4 != 4 || int(binary.BigEndian.Uint16(b[2:4])) != n {
		return errors.New("malformed IPv4 packet")
	}
	if intercept != nil {
		handled, err := intercept(b)
		if handled || err != nil {
			return err
		}
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer p.DecRef()
	link.InjectInbound(ipv4.ProtocolNumber, p)
	return nil
}
func writePackets(ctx context.Context, c net.Conn, link *channel.Endpoint) {
	defer c.Close()
	for {
		p := link.ReadContext(ctx)
		if p == nil {
			return
		}
		err := writeIP(c, p)
		p.DecRef()
		if err != nil {
			return
		}
	}
}

type packetFlows struct {
	quicIDs quicTracker
	ctx     context.Context
	dial    routeDial
	mu      sync.Mutex
	stopped bool
	count   int
	workers sync.WaitGroup
}

func (p *packetFlows) admit() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.ctx.Err() != nil || p.count >= 128 {
		return false
	}
	p.count++
	p.workers.Add(1)
	return true
}
func (p *packetFlows) release() { p.mu.Lock(); p.count--; p.mu.Unlock(); p.workers.Done() }
func (p *packetFlows) forward(network string, id stack.TransportEndpointID, client net.Conn) {
	defer p.release()
	defer client.Close()
	ctx := context.WithValue(p.ctx, inboundKey{}, "IP Gateway")
	destination := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
	source := net.JoinHostPort(id.RemoteAddress.String(), strconv.Itoa(int(id.RemotePort)))
	if network == "udp" {
		p.forwardUDP(ctx, client, destination, source)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	upstream, err := p.dial(ctx, network, destination, source)
	cancel()
	if err != nil {
		return
	}
	defer upstream.Close()
	relay(p.ctx, client, client, upstream)
}

// Read before dialing so protocol rules see the first datagram. If a
// handshake appears later, retire the old route before sending that packet.
func (p *packetFlows) forwardUDP(ctx context.Context, client net.Conn, destination, source string) {
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	buf := make([]byte, 65535)
	client.SetReadDeadline(time.Now().Add(udpIdle))
	scope, _, _ := net.SplitHostPort(source)
	n, err := client.Read(buf)
	protocol := "QUIC"
	if err == nil {
		protocol = p.quicIDs.classify(scope, buf[:n])
	}
	for err == nil {
		dialCtx, cancel := context.WithTimeout(withRouteProtocol(ctx, protocol), 10*time.Second)
		upstream, dialErr := p.dial(dialCtx, "udp", destination, source)
		cancel()
		if dialErr != nil {
			return
		}
		n, err = p.relayGatewayUDP(ctx, client, upstream, buf, n, protocol, scope)
		protocol = "QUIC"
	}
}

// A nil error returns the unsent QUIC handshake in buf for a fresh dial.
func (p *packetFlows) relayGatewayUDP(ctx context.Context, client, upstream net.Conn, buf []byte, n int, protocol, scope string) (int, error) {
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	retiring, done := make(chan struct{}), make(chan struct{})
	defer func() {
		close(retiring)
		upstream.Close()
		// Interrupt a blocked reply before waiting for the old route.
		client.SetWriteDeadline(time.Now())
		<-done
		client.SetWriteDeadline(time.Time{})
	}()
	go func() {
		defer close(done)
		reply := make([]byte, 65535)
		for {
			upstream.SetReadDeadline(time.Now().Add(udpIdle))
			size, err := upstream.Read(reply)
			if err == nil {
				if protocol == "QUIC" {
					p.quicIDs.remember(scope, reply[:size], true)
				}
				_, err = client.Write(reply[:size])
			}
			if err != nil {
				select {
				case <-retiring:
				default:
					client.Close()
					upstream.Close()
				}
				return
			}
		}
	}()
	for {
		if _, err := upstream.Write(buf[:n]); err != nil {
			return 0, err
		}
		client.SetReadDeadline(time.Now().Add(udpIdle))
		size, err := client.Read(buf)
		if err != nil {
			return 0, err
		}
		n = size
		if protocol != "QUIC" && p.quicIDs.classify(scope, buf[:n]) == "QUIC" {
			return n, nil
		}
	}
}

type serializedIPConn struct {
	net.Conn
	mu sync.Mutex
}

func (c *serializedIPConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.Write(b)
}
func servePacketPeer(parent context.Context, raw net.Conn, dial routeDial, leases *dhcp.Virtual, policy func() dhcp.Policy) {
	c := &serializedIPConn{Conn: raw}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	s, link, err := newIPLink()
	if err != nil {
		return
	}
	defer link.Close()
	defer s.Wait()
	if s.SetPromiscuousMode(1, true) != nil || s.SetSpoofing(1, true) != nil {
		s.Close()
		return
	}
	flows := &packetFlows{ctx: ctx, dial: dial}
	tcpForward := tcp.NewForwarder(s, 0, 128, func(req *tcp.ForwarderRequest) {
		if !flows.admit() {
			req.Complete(true)
			return
		}
		id := req.ID()
		var q waiter.Queue
		ep, err := req.CreateEndpoint(&q)
		req.Complete(err != nil)
		if err != nil {
			flows.release()
			return
		}
		flows.forward("tcp", id, gonet.NewTCPConn(&q, ep))
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForward.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		if !flows.admit() {
			return true
		}
		var q waiter.Queue
		ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &q)
		if err != nil {
			flows.release()
			return true
		}
		ep.SocketOptions().SetReusePort(true)
		local := tcpip.FullAddress{NIC: 1, Addr: id.LocalAddress, Port: id.LocalPort}
		remote := tcpip.FullAddress{NIC: 1, Addr: id.RemoteAddress, Port: id.RemotePort}
		if ep.Bind(local) != nil || ep.Connect(remote) != nil {
			ep.Close()
			flows.release()
			return true
		}
		ep.(stack.TransportEndpoint).HandlePacket(id, pkt)
		go flows.forward("udp", id, gonet.NewUDPConn(&q, ep))
		return true
	})
	written := make(chan struct{})
	go func() { defer close(written); writePackets(ctx, c, link) }()
	var intercept interceptIP
	if leases != nil {
		intercept = func(frame []byte) (bool, error) {
			return answerPacketDHCP(frame, leases, policy, func(b []byte) error { _, err := c.Write(appendFrame(b)); return err })
		}
	}
	for readIP(c, link, intercept) == nil {
	}
	cancel()
	c.Close()
	flows.mu.Lock()
	flows.stopped = true
	flows.mu.Unlock()
	s.Close()
	flows.workers.Wait()
	<-written
}
