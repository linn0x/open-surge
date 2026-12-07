// Package splitroute contains the bounded management protocol shared by the
// administrator's route helper and the unprivileged forwarding process.
package splitroute

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var physicalName = regexp.MustCompile("^en[0-9]+$")
var utunName = regexp.MustCompile("^utun[0-9]+$")

type Plan struct {
	Targets []netip.Addr
	Egress  string
}

func Parse(hosts []string, egress string) (Plan, error) {
	var p Plan
	if len(hosts) == 0 || len(hosts) > 32 {
		return p, errors.New("choose between 1 and 32 distinct IPv4 hosts")
	}
	if !physicalName.MatchString(egress) {
		return p, errors.New("choose a physical Ethernet or Wi-Fi interface such as en0")
	}
	p.Egress = egress
	for _, s := range hosts {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
			return Plan{}, fmt.Errorf("invalid unicast IPv4 host %q", s)
		}
		if p.Includes(ip) {
			return Plan{}, fmt.Errorf("duplicate selected host %s", ip)
		}
		p.Targets = append(p.Targets, ip)
	}
	return p, nil
}
func (p Plan) Includes(ip netip.Addr) bool {
	for _, v := range p.Targets {
		if ip == v {
			return true
		}
	}
	return false
}
func Physical(name string) (*net.Interface, error) {
	if !physicalName.MatchString(name) {
		return nil, errors.New("expected a physical en interface")
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
		return nil, fmt.Errorf("%s is not an active physical interface", name)
	}
	return iface, nil
}

type Tunnel struct {
	File  *os.File
	Name  string
	Index int
	Local netip.Addr
}
type Backend interface {
	Open(context.Context, Plan) (Tunnel, error)
	Configure(context.Context, Tunnel) error
	AddHost(context.Context, Tunnel, netip.Addr) error
	// Detach closes this handle's interface; routes attached to it are purged
	// by Darwin. Prior or independently replaced routes belong to another NIC.
	Detach(Tunnel) error
}

func Run(ctx context.Context, plan Plan, b Backend, c net.Conn) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	defer c.Close()
	// The core only sends its activation acknowledgement after our ready message.
	// EOF before then cancels setup, including an in-progress route command.
	ack := make(chan error, 1)
	go func() {
		var data [1]byte
		_, e := io.ReadFull(c, data[:])
		if e == nil && data[0] != 'A' {
			e = errors.New("invalid activation acknowledgement")
		}
		if e != nil {
			cancel()
		}
		ack <- e
	}()
	if err = ctx.Err(); err != nil {
		return err
	}
	tunnel, err := b.Open(ctx, plan)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, b.Detach(tunnel)) }()
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = b.Configure(ctx, tunnel); err != nil {
		return err
	}
	for _, ip := range plan.Targets {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = b.AddHost(ctx, tunnel, ip); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if !utunName.MatchString(tunnel.Name) || !tunnel.Local.Is4() {
		return errors.New("invalid tunnel metadata")
	}
	if err = c.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(c, "OSR1 %s %s\n", tunnel.Name, tunnel.Local); err != nil {
		return err
	}
	if err = c.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}
	if err = c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if err = <-ack; err != nil {
		return err
	}
	c.SetReadDeadline(time.Time{})
	return pump(ctx, tunnel.File, c, tunnel.Local, plan)
}
func ParseHello(s string) (string, netip.Addr, error) {
	f := strings.Fields(s)
	if len(f) != 3 || f[0] != "OSR1" || !utunName.MatchString(f[1]) {
		return "", netip.Addr{}, errors.New("invalid route-helper handshake")
	}
	ip, err := netip.ParseAddr(f[2])
	if err != nil || !ip.Is4() || !netip.MustParsePrefix("198.18.0.0/15").Contains(ip) {
		return "", netip.Addr{}, errors.New("invalid tunnel IPv4 address")
	}
	return f[1], ip, nil
}
func allowed(ip []byte, local netip.Addr, p Plan, out bool) bool {
	if len(ip) < 28 || ip[0] != 0x45 || binary.BigEndian.Uint16(ip[6:8])&0xbfff != 0 || int(binary.BigEndian.Uint16(ip[2:4])) != len(ip) {
		return false
	}
	switch ip[9] {
	case 6:
		if len(ip) < 40 {
			return false
		}
		offset := int(ip[32]>>4) * 4
		if offset < 20 || offset > len(ip)-20 {
			return false
		}
	case 17:
		if int(binary.BigEndian.Uint16(ip[24:26])) != len(ip)-20 {
			return false
		}
	default:
		return false
	}
	source, dest := netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
	if out {
		return source == local && p.Includes(dest)
	}
	return dest == local && p.Includes(source)
}
func pump(ctx context.Context, tunnel *os.File, c net.Conn, local netip.Addr, p Plan) error {
	// Darwin AF_INET=2; header uses network byte order in both directions.
	var once sync.Once
	closeBoth := func() { once.Do(func() { c.Close(); tunnel.Close() }) }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	done := make(chan error, 2)
	go func() {
		in := make([]byte, 4+65535)
		for {
			n, e := tunnel.Read(in)
			if e != nil {
				done <- e
				return
			}
			if n < 24 || binary.BigEndian.Uint32(in[:4]) != 2 || !allowed(in[4:n], local, p, true) {
				continue
			}
			binary.BigEndian.PutUint16(in[2:4], uint16(n-4))
			if _, e = c.Write(in[2:n]); e != nil {
				done <- e
				return
			}
		}
	}()
	go func() {
		in := make([]byte, 4+65535)
		binary.BigEndian.PutUint32(in[:4], 2)
		var size [2]byte
		for {
			if _, e := io.ReadFull(c, size[:]); e != nil {
				done <- e
				return
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n < 20 {
				done <- errors.New("invalid frame size")
				return
			}
			if _, e := io.ReadFull(c, in[4:n+4]); e != nil {
				done <- e
				return
			}
			if !allowed(in[4:n+4], local, p, false) {
				continue
			}
			written, e := tunnel.Write(in[:n+4])
			if e != nil {
				done <- e
				return
			}
			if written != n+4 {
				done <- io.ErrShortWrite
				return
			}
		}
	}()
	err := <-done
	closeBoth()
	<-done
	if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
