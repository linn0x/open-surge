// Package dhcp implements directly connected DHCPv4, with separate loopback
// and explicitly configured macOS interface transports.
package dhcp

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
)

const (
	discover = 1
	offer    = 2
	request  = 3
	decline  = 4
	ack      = 5
	nak      = 6
	release  = 7
	inform   = 8
)

var magic = []byte{99, 130, 83, 99}
var serverID = netip.MustParseAddr("192.0.2.1")

type packet struct {
	op, kind byte
	xid      uint32
	ci, yi   netip.Addr
	mac      net.HardwareAddr
	fixed    []byte
	options  map[byte][]byte
}

func parse(raw []byte) (packet, error) {
	var p packet
	if len(raw) < 240 || len(raw) > 8192 || (raw[0] != 1 && raw[0] != 2) || raw[1] != 1 || raw[2] != 6 || raw[3] != 0 || !bytes.Equal(raw[236:240], magic) || !bytes.Equal(raw[24:28], []byte{0, 0, 0, 0}) {
		return p, errors.New("invalid or relayed DHCPv4 header")
	}
	p.op = raw[0]
	p.xid = binary.BigEndian.Uint32(raw[4:8])
	p.fixed = raw[:240]
	p.ci, _ = netip.AddrFromSlice(raw[12:16])
	p.yi, _ = netip.AddrFromSlice(raw[16:20])
	p.mac = net.HardwareAddr(raw[28:34])
	p.options = make(map[byte][]byte)
	ended := false
	for n := 240; n < len(raw); {
		key := raw[n]
		n++
		if key == 0 {
			continue
		}
		if key == 255 {
			ended = true
			break
		}
		if n >= len(raw) {
			return p, errors.New("truncated DHCP option")
		}
		length := int(raw[n])
		n++
		if n+length > len(raw) {
			return p, errors.New("invalid DHCP option length")
		}
		if _, found := p.options[key]; found {
			return p, errors.New("duplicate DHCP option")
		}
		p.options[key] = raw[n : n+length]
		n += length
	}
	if !ended || len(p.options[53]) != 1 {
		return p, errors.New("missing DHCP message type or end")
	}
	for _, key := range []byte{50, 51, 54} {
		if v, ok := p.options[key]; ok && len(v) != 4 {
			return p, errors.New("invalid address or timer option")
		}
	}
	if id, ok := p.options[61]; ok && len(id) < 2 {
		return p, errors.New("invalid client identifier")
	}
	p.kind = p.options[53][0]
	return p, nil
}
func (p packet) client() string {
	if id := p.options[61]; len(id) > 0 {
		return "id:" + hex.EncodeToString(id)
	}
	return "mac:" + p.mac.String()
}
func (p packet) address(key byte) netip.Addr { a, _ := netip.AddrFromSlice(p.options[key]); return a }
func (p packet) hostname() string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, string(p.options[12]))
}
func opt(dst []byte, key byte, value []byte) []byte {
	return append(append(dst, key, byte(len(value))), value...)
}
func u32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func finish(raw []byte) []byte {
	raw = append(raw, 255)
	if len(raw) < 300 {
		raw = append(raw, make([]byte, 300-len(raw))...)
	}
	return raw
}
func reply(plan networkPlan, p packet, kind byte, ip netip.Addr, lease uint32) []byte {
	raw := make([]byte, 240)
	raw[0] = 2
	raw[1] = 1
	raw[2] = 6
	copy(raw[4:8], p.fixed[4:8])
	copy(raw[10:12], p.fixed[10:12])
	copy(raw[28:34], p.mac)
	copy(raw[236:], magic)
	if ip.Is4() {
		copy(raw[16:20], ip.AsSlice())
	}
	if kind == ack && !p.ci.IsUnspecified() {
		copy(raw[12:16], p.ci.AsSlice())
	}
	raw = opt(raw, 53, []byte{kind})
	raw = opt(raw, 54, plan.Server.Addr().AsSlice())
	if id := p.options[61]; id != nil {
		raw = opt(raw, 61, id)
	}
	if kind != nak {
		raw = opt(raw, 1, net.CIDRMask(plan.Server.Bits(), 32))
		if plan.Router.IsValid() {
			raw = opt(raw, 3, plan.Router.AsSlice())
		}
		if len(plan.DNS) > 0 {
			var addresses []byte
			for _, dns := range plan.DNS {
				addresses = append(addresses, dns.AsSlice()...)
			}
			raw = opt(raw, 6, addresses)
		}
	}
	if lease > 0 {
		raw = opt(raw, 51, u32(lease))
		if lease >= 8 {
			raw = opt(raw, 58, u32(lease/2))
			raw = opt(raw, 59, u32(uint32(uint64(lease)*7/8)))
		}
	}
	return finish(raw)
}
