//go:build darwin

package dhcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

func StartLAN(dir string, p Policy, c LANConfig) (*Server, error) {
	plan, err := networkPlanFor(c)
	if err != nil {
		return nil, err
	}
	iface, err := c.checkInterface()
	if err != nil {
		return nil, err
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, ip := range addresses {
		if network, _, e := net.ParseCIDR(ip.String()); e == nil && network.To4() != nil {
			var a [4]byte
			copy(a[:], network.To4())
			plan.reserved[netip.AddrFrom4(a)] = true
		}
	}
	hash := sha256.Sum256([]byte(c.Interface + "/" + c.Server.Masked().String()))
	b, err := openBookOn(dir, p, plan, "dhcp-"+hex.EncodeToString(hash[:8])+".json")
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var socketErr error
		err := raw.Control(func(fd uintptr) {
			socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			if socketErr == nil {
				socketErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			}
		})
		if err != nil {
			return err
		}
		return socketErr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:67")
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, errors.New("unable to bind IPv4 DHCP socket")
	}
	s := &Server{conn: conn, book: b, done: make(chan struct{}), iface: c.Interface}
	go s.serve()
	return s, nil
}
