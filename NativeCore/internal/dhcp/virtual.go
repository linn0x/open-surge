package dhcp

import (
	"net/netip"
	"time"
)

// Virtual serves a private IPv4 link. Its router address belongs to that link's
// userspace IP stack. No host UDP socket is opened.
type Virtual struct{ leases *book }

func NewVirtual(dir string, policy Policy) (*Virtual, error) {
	plan := isolatedPlan()
	plan.Router = plan.Server.Addr()
	b, err := openBookOn(dir, policy, plan, "packet-gateway-leases.json")
	if err != nil {
		return nil, err
	}
	return &Virtual{b}, nil
}
func (v *Virtual) Leases() []Lease      { return v.leases.list(time.Now()) }
func (v *Virtual) ServerIP() netip.Addr { return v.leases.plan.Server.Addr() }
func (v *Virtual) Reply(payload []byte, src netip.Addr, policy Policy) ([]byte, netip.Addr, error) {
	p, err := parse(payload)
	if err != nil || p.op != 1 || !validLANPeer(v.leases.plan, p, netip.AddrPortFrom(src, 68)) {
		return nil, netip.Addr{}, nil
	}
	v.leases.setPolicy(policy)
	out, err := v.leases.handlePacket(p, time.Now().UTC())
	if len(out) == 0 {
		return nil, netip.Addr{}, err
	}
	return out, lanDestination(p, out).Addr(), err
}
