package main

import (
	"crypto/tls"
	"net"

	"golang.org/x/sys/unix"
)

func smartLossPenalty(conn net.Conn) float64 {
	for {
		switch c := conn.(type) {
		case *outboundStream:
			conn = c.transport
		case *tls.Conn:
			conn = c.NetConn()
		case *net.TCPConn:
			raw, err := c.SyscallConn()
			if err != nil {
				return 0
			}
			var penalty float64
			_ = raw.Control(func(fd uintptr) {
				s, e := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
				if e == nil && s.Txpackets > 0 {
					penalty = 5000 * float64(s.Txretransmitpackets) / float64(s.Txpackets)
				}
			})
			return penalty
		default:
			return 0
		}
	}
}
