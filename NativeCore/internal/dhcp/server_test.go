package dhcp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUDPLeaseLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Start(dir, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	ep := s.conn.LocalAddr().(*net.UDPAddr)
	if !ep.IP.IsLoopback() || ep.Port <= 1023 {
		t.Fatalf("unexpected listener %v", ep)
	}
	if err = s.TestClient("acquire"); err != nil {
		t.Fatal(err)
	}
	initial := s.Status()
	if len(initial.Leases) != 1 || initial.Leases[0].State != "bound" {
		t.Fatal(initial)
	}
	s.Close()
	s, err = Start(dir, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.TestClient("renew"); err != nil {
		t.Fatal(err)
	}
	rows := s.Status().Leases
	if rows[0].Address != initial.Leases[0].Address || !rows[0].Expires.After(initial.Leases[0].Expires) {
		t.Fatal(rows)
	}
	if err = s.TestClient("release"); err != nil {
		t.Fatal(err)
	}
	if len(s.Status().Leases) != 0 {
		t.Fatal("lease not released")
	}
}
func TestRequestsOwnershipTimersExpiryAndDecline(t *testing.T) {
	b, err := openBook("", Policy{Minimum: 10, Default: 20, Maximum: 40})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	m1 := net.HardwareAddr{2, 1, 2, 3, 4, 5}
	m2 := net.HardwareAddr{2, 2, 2, 3, 4, 5}
	zero := netip.Addr{}
	packetTo := func(kind byte, xid uint32, mac net.HardwareAddr, current netip.Addr, options map[byte][]byte, want byte) packet {
		t.Helper()
		p, err := b.handle(requestPacket(kind, xid, mac, current, options), now)
		if err != nil {
			t.Fatal(err)
		}
		if want == 0 {
			if p != nil {
				t.Fatalf("unexpected reply to %d", kind)
			}
			return packet{}
		}
		r, e := parse(p)
		if e != nil || r.kind != want || r.xid != xid || r.op != 2 {
			t.Fatalf("type %d: %#v %v", kind, r, e)
		}
		if r.options[3] != nil || r.options[6] != nil {
			t.Fatal("sandbox advertised a router or DNS server")
		}
		return r
	}
	a := packetTo(discover, 7, m1, zero, map[byte][]byte{51: u32(1)}, offer)
	if n := binary.BigEndian.Uint32(a.options[51]); n != 10 {
		t.Fatal(n)
	}
	other := packetTo(discover, 3, m2, zero, map[byte][]byte{50: a.yi.AsSlice()}, offer)
	if other.yi == a.yi {
		t.Fatal("duplicate offer")
	}
	opts := map[byte][]byte{50: a.yi.AsSlice(), 54: serverID.AsSlice(), 51: u32(999)}
	packetTo(request, 7, m2, zero, opts, nak)
	packetTo(request, 8, m1, zero, opts, 0)
	bound := packetTo(request, 7, m1, zero, opts, ack)
	if binary.BigEndian.Uint32(bound.options[51]) != 40 || binary.BigEndian.Uint32(bound.options[58]) != 20 || binary.BigEndian.Uint32(bound.options[59]) != 35 {
		t.Fatal(bound.options)
	}
	packetTo(release, 9, m2, a.yi, map[byte][]byte{54: serverID.AsSlice()}, 0)
	packetTo(request, 10, m1, zero, map[byte][]byte{50: a.yi.AsSlice()}, ack) // INIT-REBOOT
	packetTo(decline, 10, m1, zero, opts, 0)
	if b.entries[a.yi.String()].State != "declined" {
		t.Fatal(b.entries)
	}
	packetTo(request, 10, m1, a.yi, nil, nak)
	now = now.Add(11 * time.Minute)
	reuse := packetTo(discover, 11, m2, zero, map[byte][]byte{50: a.yi.AsSlice()}, offer)
	if reuse.yi != a.yi {
		t.Fatal("expired quarantine not reclaimed")
	}
	packetTo(request, 11, m2, zero, map[byte][]byte{50: reuse.yi.AsSlice(), 54: []byte{192, 0, 2, 2}}, 0)
	p := requestPacket(discover, 11, m2, zero, nil)
	p[24] = 1
	if got, e := b.handle(p, now); got != nil || e != nil {
		t.Fatal("accepted relayed packet")
	}
}
func TestBadPersistenceNeverAcknowledgesLease(t *testing.T) {
	dir := t.TempDir()
	b, err := openBook(dir, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(dir, "gateway-leases.json"), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := b.handle(requestPacket(discover, 1, testMAC, netip.Addr{}, nil), time.Now())
	if err == nil || data != nil || len(b.entries) != 0 {
		t.Fatal("published uncommitted offer")
	}
}
func TestIndependentRFC2131Datagram(t *testing.T) {
	s, err := Start("", Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	conn, err := net.Dial("udp4", s.Status().Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	// Independently assemble a BOOTP request; option 0 is padding.
	raw := make([]byte, 300)
	copy(raw, []byte{1, 1, 6, 0, 0xc0, 0xff, 0xee, 0x01})
	copy(raw[28:], []byte{0x02, 1, 2, 3, 4, 5})
	copy(raw[236:], []byte{99, 130, 83, 99, 0, 53, 1, 1, 61, 7, 1, 2, 1, 2, 3, 4, 5, 50, 4, 192, 0, 2, 22, 255})
	if _, err = conn.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n < 300 || buf[0] != 2 || binary.BigEndian.Uint32(buf[4:8]) != 0xc0ffee01 || net.IP(buf[16:20]).String() != "192.0.2.22" || buf[240] != 53 || buf[242] != 2 {
		t.Fatalf("unexpected offer %x", buf[:n])
	}
}

func TestLANPlanAndReplyWithoutBindingInterface(t *testing.T) {
	c := LANConfig{Interface: "test-interface", Server: netip.MustParsePrefix("10.11.2.1/24"), First: netip.MustParseAddr("10.11.2.2"), Last: netip.MustParseAddr("10.11.2.100"), Router: netip.MustParseAddr("10.11.2.2"), DNS: []netip.Addr{netip.MustParseAddr("10.11.2.3")}, Reserved: []netip.Addr{netip.MustParseAddr("10.11.2.4")}}
	plan, err := networkPlanFor(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openBookOn("", Policy{}, plan, "")
	if err != nil {
		t.Fatal(err)
	}
	raw := requestPacket(discover, 123, testMAC, netip.Addr{}, nil)
	out, err := b.handle(raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	offer, err := parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if offer.yi.String() != "10.11.2.5" || offer.address(3) != c.Router || offer.address(6) != c.DNS[0] || offer.address(54) != c.Server.Addr() {
		t.Fatal(offer)
	}
	req, _ := parse(raw)
	if lanDestination(req, out).String() != "255.255.255.255:68" {
		t.Fatal("unexpected offer destination")
	}
	req.ci = offer.yi
	if lanDestination(req, reply(plan, req, ack, offer.yi, 60)).Addr() != offer.yi {
		t.Fatal("renewal should unicast")
	}
	c.Last = netip.MustParseAddr("10.11.3.1")
	if c.Validate() == nil {
		t.Fatal("cross-subnet pool accepted")
	}
}

// Requests with an off-link source or inconsistent ciaddr cannot change leases.
func TestLANFiltersClientBeforeUpdatingState(t *testing.T) {
	p := packet{ci: netip.MustParseAddr("192.0.2.12")}
	plan := isolatedPlan()
	if validLANPeer(plan, p, netip.MustParseAddrPort("192.0.2.99:68")) || validLANPeer(plan, p, netip.MustParseAddrPort("192.0.2.12:67")) {
		t.Fatal("accepted foreign source")
	}
	if !validLANPeer(plan, p, netip.MustParseAddrPort("192.0.2.12:68")) {
		t.Fatal("dropped renewal")
	}
	p.ci = netip.IPv4Unspecified()
	if validLANPeer(plan, p, netip.MustParseAddrPort("198.51.100.12:68")) || !validLANPeer(plan, p, netip.MustParseAddrPort("0.0.0.0:68")) {
		t.Fatal("bad discovery source filtering")
	}
}
