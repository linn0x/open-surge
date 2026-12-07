//go:build darwin

package splitroute

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type Darwin struct{}

func command(ctx context.Context, path string, args ...string) (string, error) {
	timed, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timed, path, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	b, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", path, strings.Join(args, " "), err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}
func routeField(output, key string) string {
	for _, line := range strings.Split(output, "\n") {
		label, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(label) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
func (Darwin) Open(ctx context.Context, p Plan) (Tunnel, error) {
	var t Tunnel
	if os.Geteuid() != 0 {
		return t, errors.New("macOS administrator authorization is required")
	}
	if _, err := Physical(p.Egress); err != nil {
		return t, err
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return t, err
	}
	local := map[netip.Addr]bool{}
	var subnets []netip.Prefix
	for _, a := range addrs {
		if n, e := netip.ParsePrefix(a.String()); e == nil && n.Addr().Is4() {
			local[n.Addr()] = true
			subnets = append(subnets, n)
		}
	}
	for _, target := range p.Targets {
		if local[target] {
			return t, fmt.Errorf("%s is assigned to this Mac", target)
		}
		for _, prefix := range subnets {
			if prefix.Bits() >= 31 || !prefix.Contains(target) {
				continue
			}
			mask := net.CIDRMask(prefix.Bits(), 32)
			raw := prefix.Masked().Addr().As4()
			for i := range raw {
				raw[i] |= ^mask[i]
			}
			if target == prefix.Masked().Addr() || target == netip.AddrFrom4(raw) {
				return t, fmt.Errorf("%s is a local network or broadcast address", target)
			}
		}
	}
	// Preserve the physical gateway needed to reach the fixed egress.
	info, err := command(ctx, "/sbin/route", "-n", "get", "-ifscope", p.Egress, "default")
	if err != nil {
		return t, err
	}
	if ip, e := netip.ParseAddr(routeField(info, "gateway")); e == nil && p.Includes(ip) {
		return t, errors.New("the physical interface's default gateway may not be selected")
	}
	// Reserve a fresh /32 outside local subnets and any more-specific existing route.
	for i := 0; i < 32; i++ {
		// The adjacent 198.19.0.0/16 is reserved for Enhanced Mode DNS answers.
		var n [2]byte
		if _, err = rand.Read(n[:]); err != nil {
			return t, err
		}
		ip := netip.AddrFrom4([4]byte{198, 18, n[0], n[1]})
		free := !p.Includes(ip)
		for _, s := range subnets {
			if s.Contains(ip) {
				free = false
				break
			}
		}
		if !free {
			continue
		}
		current, e := command(ctx, "/sbin/route", "-n", "get", "-inet", ip.String())
		if e != nil {
			return t, e
		}
		if routeField(current, "destination") != "default" && routeField(current, "destination") != "0.0.0.0" {
			continue
		}
		t.Local = ip
		break
	}
	if !t.Local.IsValid() {
		return t, errors.New("no free tunnel address within 198.18.0.0/16")
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return t, err
	}
	unix.CloseOnExec(fd)
	success := false
	defer func() {
		if !success {
			unix.Close(fd)
		}
	}()
	var ctl unix.CtlInfo
	copy(ctl.Name[:], "com.apple.net.utun_control")
	if err = unix.IoctlCtlInfo(fd, &ctl); err != nil {
		return t, err
	}
	if err = unix.Connect(fd, &unix.SockaddrCtl{ID: ctl.Id}); err != nil {
		return t, err
	}
	t.Name, err = unix.GetsockoptString(fd, 2, 2)
	if err != nil {
		return t, err
	}
	iface, err := net.InterfaceByName(t.Name)
	if err != nil {
		return t, err
	}
	t.Index = iface.Index
	if !utunName.MatchString(t.Name) {
		return t, errors.New("unexpected tunnel interface")
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return t, err
	}
	t.File = os.NewFile(uintptr(fd), t.Name)
	if t.File == nil {
		return t, errors.New("could not open utun descriptor")
	}
	success = true
	return t, nil
}
func (Darwin) Configure(ctx context.Context, t Tunnel) error {
	_, e := command(ctx, "/sbin/ifconfig", t.Name, "inet", t.Local.String(), t.Local.String(), "netmask", "255.255.255.255", "mtu", "1500", "up")
	return e
}
func (Darwin) AddHost(ctx context.Context, t Tunnel, ip netip.Addr) error {
	// Never issue change, replace or delete against administrator-owned routes.
	if _, e := command(ctx, "/sbin/route", "-n", "add", "-host", ip.String(), "-interface", t.Name); e != nil {
		return e
	}
	found, e := command(ctx, "/sbin/route", "-n", "get", "-inet", ip.String())
	if e != nil {
		return e
	}
	if routeField(found, "interface") != t.Name {
		return fmt.Errorf("new route for %s did not select %s", ip, t.Name)
	}
	return nil
}
func (Darwin) Detach(t Tunnel) error {
	err := t.File.Close()
	if err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	until := time.Now().Add(4 * time.Second)
	for {
		interfaces, e := net.Interfaces()
		if e != nil {
			return e
		}
		attached := false
		for _, iface := range interfaces {
			if iface.Index == t.Index && iface.Name == t.Name {
				attached = true
				break
			}
		}
		if !attached {
			return nil
		}
		if time.Now().After(until) {
			return fmt.Errorf("macOS has not finished detaching %s", t.Name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
