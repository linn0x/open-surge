package main

import (
	"encoding/binary"
	"github.com/noisysockets/netstack/pkg/tcpip"
	"github.com/noisysockets/netstack/pkg/tcpip/checksum"
	"github.com/noisysockets/netstack/pkg/tcpip/header"
	"net.opensurge/core/internal/dhcp"
	"net/netip"
)

func udp4Packet(src, dst netip.Addr, from, to uint16, data []byte) []byte {
	out := make([]byte, 28+len(data))
	h := header.IPv4(out)
	h.Encode(&header.IPv4Fields{TotalLength: uint16(len(out)), TTL: 64, Protocol: 17, SrcAddr: tcpip.AddrFrom4(src.As4()), DstAddr: tcpip.AddrFrom4(dst.As4())})
	h.SetChecksum(^h.CalculateChecksum())
	u := header.UDP(out[20:])
	u.Encode(&header.UDPFields{SrcPort: from, DstPort: to, Length: uint16(len(u))})
	copy(out[28:], data)
	sum := header.PseudoHeaderChecksum(17, h.SourceAddress(), h.DestinationAddress(), uint16(len(u)))
	value := ^checksum.Checksum(u, sum)
	if value == 0 {
		value = 0xffff
	}
	u.SetChecksum(value)
	return out
}
func answerPacketDHCP(b []byte, service *dhcp.Virtual, policy func() dhcp.Policy, respond func([]byte) error) (bool, error) {
	ip := header.IPv4(b)
	if !ip.IsValid(len(b)) || ip.Protocol() != 17 || ip.FragmentOffset() != 0 || ip.Flags()&header.IPv4FlagMoreFragments != 0 {
		return false, nil
	}
	dst := netip.AddrFrom4(ip.DestinationAddress().As4())
	if dst != service.ServerIP() && dst != netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false, nil
	}
	u := header.UDP(b[ip.HeaderLength():])
	if len(u) < 8 || u.SourcePort() != 68 || u.DestinationPort() != 67 {
		return false, nil
	}
	if int(u.Length()) != len(u) || ip.CalculateChecksum() != 0xffff {
		return true, nil
	}
	sum := header.PseudoHeaderChecksum(17, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(u)))
	if u.Checksum() != 0 && checksum.Checksum(u, sum) != 0xffff {
		return true, nil
	}
	payload, target, err := service.Reply(u[8:], netip.AddrFrom4(ip.SourceAddress().As4()), policy())
	if err != nil || len(payload) == 0 {
		return true, err
	}
	return true, respond(udp4Packet(service.ServerIP(), target, 67, 68, payload))
}
func appendFrame(data []byte) []byte {
	frame := make([]byte, len(data)+2)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(data)))
	copy(frame[2:], data)
	return frame
}
