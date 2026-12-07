//go:build darwin

package main

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"net.opensurge/core/internal/splitroute"
	"os"
	"syscall"
	"time"
)

func scopedSplitCarrier(iface *net.Interface) splitCarrier {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		current, err := splitroute.Physical(iface.Name)
		if err != nil || current.Index != iface.Index {
			return nil, errors.New("selected egress interface is no longer available")
		}
		d := net.Dialer{Timeout: 8 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
			var option error
			if err := c.Control(func(fd uintptr) { option = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index) }); err != nil {
				return err
			}
			return option
		}}
		return d.DialContext(ctx, network+"4", address)
	}
}
func adminRoutePeer(c net.Conn, cdhash string) bool {
	return splitroute.VerifyPeer(c, 0, 0, "", cdhash)
}
func currentCoreBirth() (string, error) { return splitroute.ProcessBirth(os.Getpid()) }
