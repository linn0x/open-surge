package dhcp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

type LANConfig struct {
	Interface string       `json:"interface"`
	Server    netip.Prefix `json:"server"`
	First     netip.Addr   `json:"first"`
	Last      netip.Addr   `json:"last"`
	Router    netip.Addr   `json:"router"`
	DNS       []netip.Addr `json:"dns"`
	Reserved  []netip.Addr `json:"reserved,omitempty"`
}
type networkPlan struct {
	LANConfig
	reserved map[netip.Addr]bool
}

func isolatedPlan() networkPlan {
	id := netip.MustParseAddr("192.0.2.1")
	return networkPlan{LANConfig{Server: netip.PrefixFrom(id, 24), First: netip.MustParseAddr("192.0.2.10"), Last: netip.MustParseAddr("192.0.2.199")}, nil}
}
func networkPlanFor(c LANConfig) (networkPlan, error) {
	p := networkPlan{c, make(map[netip.Addr]bool)}
	valid := func(ip netip.Addr) bool {
		return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	if c.Interface == "" || !valid(c.Server.Addr()) || c.Server.Bits() > 30 || !valid(c.First) || !valid(c.Last) || !c.Server.Contains(c.First) || !c.Server.Contains(c.Last) || c.Last.Less(c.First) {
		return p, errors.New("choose an interface, IPv4 server/prefix, and ordered DHCP pool in that subnet")
	}
	mask := net.CIDRMask(c.Server.Bits(), 32)
	ip := c.Server.Addr().As4()
	for i := range ip {
		ip[i] |= ^mask[i]
	}
	broadcast := netip.AddrFrom4(ip)
	network := c.Server.Masked().Addr()
	if c.Server.Addr() == network || c.Server.Addr() == broadcast || c.First == network || c.Last == broadcast {
		return p, errors.New("server and pool must exclude network and broadcast addresses")
	}
	p.reserved[c.Server.Addr()] = true
	if c.Router.IsValid() {
		if !valid(c.Router) || !c.Server.Contains(c.Router) || c.Router == network || c.Router == broadcast {
			return p, errors.New("router must be a usable address on the selected subnet")
		}
		p.reserved[c.Router] = true
	}
	if len(c.DNS) > 63 {
		return p, errors.New("too many DHCP DNS servers")
	}
	for _, ip := range c.DNS {
		if !valid(ip) {
			return p, errors.New("invalid DHCP DNS address")
		}
		p.reserved[ip] = true
	}
	for _, ip := range c.Reserved {
		if !valid(ip) || !c.Server.Contains(ip) {
			return p, errors.New("invalid reserved address")
		}
		p.reserved[ip] = true
	}
	return p, nil
}
func (p networkPlan) inPool(ip netip.Addr) bool {
	return ip.Is4() && !ip.Less(p.First) && !p.Last.Less(ip) && !p.reserved[ip]
}
func (c LANConfig) checkInterface() (*net.Interface, error) {
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagBroadcast == 0 {
		return nil, fmt.Errorf("%s is not an active broadcast interface", c.Interface)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addresses {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p == c.Server {
			return iface, nil
		}
	}
	return nil, fmt.Errorf("address %s must already belong to %s", c.Server, c.Interface)
}
func lanDestination(request packet, response []byte) netip.AddrPort {
	// Before configuring an interface many clients cannot receive unicast.
	// Broadcast to the explicitly bound link when no configured client address
	// exists; use ciaddr for renewal and INFORM. No relays are supported.
	dst := netip.MustParseAddr("255.255.255.255")
	r, err := parse(response)
	if err == nil && r.kind != nak && !request.ci.IsUnspecified() {
		dst = request.ci
	}
	return netip.AddrPortFrom(dst, 68)
}

func (c LANConfig) Validate() error { _, e := networkPlanFor(c); return e }
