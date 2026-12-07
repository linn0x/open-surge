package dhcp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

type Status struct {
	Interface string  `json:"interface,omitempty"`
	Running   bool    `json:"running"`
	Endpoint  string  `json:"endpoint"`
	Leases    []Lease `json:"leases"`
	Policy    Policy  `json:"policy"`
	Error     string  `json:"error,omitempty"`
}
type Server struct {
	iface     string
	conn      *net.UDPConn
	book      *book
	done      chan struct{}
	errorMu   sync.Mutex
	lastError string
}

func Start(dir string, policy Policy) (*Server, error) {
	b, err := openBook(dir, policy)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	s := &Server{conn: conn, book: b, done: make(chan struct{})}
	go s.serve()
	return s, nil
}
func (s *Server) recordError(err error) {
	s.errorMu.Lock()
	s.lastError = err.Error()
	s.errorMu.Unlock()
}
func (s *Server) serve() {
	defer close(s.done)
	buf := make([]byte, 8193)
	for {
		n, peer, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.recordError(err)
			}
			return
		}
		p, err := parse(buf[:n])
		if err != nil || p.op != 1 {
			continue
		}
		if s.iface == "" {
			if !peer.Addr().IsLoopback() {
				continue
			}
		} else if !validLANPeer(s.book.plan, p, peer) {
			continue
		}
		data, err := s.book.handlePacket(p, time.Now().UTC())
		if err != nil {
			s.recordError(err)
			continue
		}
		if len(data) == 0 {
			continue
		}
		dst := peer
		if s.iface != "" {
			dst = lanDestination(p, data)
		}
		if _, err = s.conn.WriteToUDPAddrPort(data, dst); err != nil && !errors.Is(err, net.ErrClosed) {
			s.recordError(err)
		}
	}
}
func validLANPeer(plan networkPlan, p packet, peer netip.AddrPort) bool {
	ip := peer.Addr()
	return peer.Port() == 68 && (ip.IsUnspecified() || plan.Server.Contains(ip)) && (p.ci.IsUnspecified() || p.ci == ip)
}
func (s *Server) Close()                  { s.conn.Close(); <-s.done }
func (s *Server) SetPolicy(policy Policy) { s.book.setPolicy(policy) }
func (s *Server) Status() Status {
	s.errorMu.Lock()
	defer s.errorMu.Unlock()
	s.book.mu.Lock()
	defer s.book.mu.Unlock()
	expire(s.book.entries, time.Now())
	running := true
	select {
	case <-s.done:
		running = false
	default:
	}
	return Status{Interface: s.iface, Running: running, Endpoint: s.conn.LocalAddr().String(), Leases: sorted(s.book.entries), Policy: s.book.policy, Error: s.lastError}
}

var testMAC = net.HardwareAddr{2, 0, 0, 0, 0, 1}

func requestPacket(kind byte, xid uint32, mac net.HardwareAddr, current netip.Addr, options map[byte][]byte) []byte {
	p := make([]byte, 240)
	p[0] = 1
	p[1] = 1
	p[2] = 6
	binary.BigEndian.PutUint32(p[4:8], xid)
	copy(p[28:34], mac)
	copy(p[236:], magic)
	if current.Is4() {
		copy(p[12:16], current.AsSlice())
	}
	p = opt(p, 53, []byte{kind})
	for k, v := range options {
		p = opt(p, k, v)
	}
	return finish(p)
}

// Exercise the exact UDP service. This client never configures an interface.
func (s *Server) TestClient(action string) error {
	if s.iface != "" {
		return errors.New("the test client runs only on the isolated service")
	}
	remote := s.conn.LocalAddr().(*net.UDPAddr)
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, remote)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	var nonce [4]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	xid := binary.BigEndian.Uint32(nonce[:])
	exchange := func(kind byte, current netip.Addr, opts map[byte][]byte, want byte) (packet, error) {
		if _, err := c.Write(requestPacket(kind, xid, testMAC, current, opts)); err != nil {
			return packet{}, err
		}
		if want == 0 {
			return packet{}, nil
		}
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		if err != nil {
			return packet{}, err
		}
		p, err := parse(buf[:n])
		if err != nil {
			return p, err
		}
		if p.op != 2 || p.kind != want || p.xid != xid || p.address(54) != serverID {
			return p, fmt.Errorf("unexpected DHCP reply type %d", p.kind)
		}
		return p, nil
	}
	if action == "acquire" {
		p, err := exchange(discover, netip.Addr{}, map[byte][]byte{12: []byte("Open Surge Test Client")}, offer)
		if err != nil {
			return err
		}
		_, err = exchange(request, netip.Addr{}, map[byte][]byte{50: p.yi.AsSlice(), 54: serverID.AsSlice()}, ack)
		return err
	}
	var ip netip.Addr
	for _, l := range s.book.list(time.Now()) {
		if l.Client == "mac:"+testMAC.String() && l.State == "bound" {
			ip = netip.MustParseAddr(l.Address)
			break
		}
	}
	if !ip.IsValid() {
		return errors.New("the test client has no active lease")
	}
	switch action {
	case "renew":
		_, err = exchange(request, ip, nil, ack)
	case "release":
		_, err = exchange(release, ip, map[byte][]byte{54: serverID.AsSlice()}, 0)
		if err == nil {
			_, err = exchange(inform, ip, nil, ack)
		}
	default:
		return errors.New("unknown test client action")
	}
	return err
}
