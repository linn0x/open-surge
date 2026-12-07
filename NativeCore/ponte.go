package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type ponteSettings struct {
	HostnameBridge string            `json:"hostname-bridge"`
	DeviceBridges  map[string]string `json:"device-bridges"`
	LocalName      string            `json:"local-name"`
	ClientProxy    string            `json:"client-proxy-name"`
	ServerProxies  []string          `json:"server-proxy-name"`
}

func devicePolicy(name string) bool {
	return strings.HasPrefix(name, "DEVICE:") && strings.TrimSpace(strings.TrimPrefix(name, "DEVICE:")) != ""
}

func (c *CoreConfig) compilePonte(defined map[string]bool) error {
	if c.Ponte.LocalName == "" {
		name, _ := os.Hostname()
		c.Ponte.LocalName = strings.TrimSuffix(name, ".local")
	}
	refs := append([]string(nil), c.Ponte.ServerProxies...)
	if c.Ponte.ClientProxy != "" {
		refs = append(refs, c.Ponte.ClientProxy)
	}
	for _, ref := range refs {
		if !defined[ref] {
			return fmt.Errorf("[Ponte] unknown relay policy %q", ref)
		}
	}
	byName := make(map[string]string)
	ports := make(map[int]bool)
	if c.Ponte.HostnameBridge != "" {
		if err := c.validatePonteBridge(c.Ponte.HostnameBridge); err != nil {
			return err
		}
		ports[c.policies[c.Ponte.HostnameBridge].Port] = true
	}
	for name, proxy := range c.Ponte.DeviceBridges {
		key := normalizedHost(name)
		if !validPonteName(key) || c.localPonteDevice(key) || byName[key] != "" {
			return fmt.Errorf("invalid or duplicate Ponte bridge device %q", name)
		}
		for peer := range c.ManagedDevices {
			if strings.EqualFold(key, peer) {
				return fmt.Errorf("duplicate self-managed and Ponte device %q", name)
			}
		}
		if err := c.validatePonteBridge(proxy); err != nil {
			return err
		}
		port := c.policies[proxy].Port
		if ports[port] {
			return fmt.Errorf("DEVICE:%s requires a dedicated Surge listener port", name)
		}
		ports[port] = true
		byName[key] = proxy
	}
	c.Ponte.DeviceBridges = byName
	return nil
}

func validPonteName(name string) bool {
	return name != "" && len(name) <= 63 && strings.IndexFunc(name, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') }) < 0
}
func (c *CoreConfig) validatePonteBridge(name string) error {
	p, ok := c.policies[name]
	ip, err := netip.ParseAddr(p.Server)
	if !ok || (p.Type != "http" && p.Type != "socks5") || p.TLS || p.DialerProxy != "" || err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("Ponte bridge %q requires an HTTP or SOCKS5 policy on a literal loopback IP", name)
	}
	target := netip.AddrPortFrom(ip.Unmap(), uint16(p.Port))
	mixed := c.BindAddress
	if mixed == "" || mixed == "localhost" {
		mixed = "127.0.0.1"
	}
	endpoints := []struct{ name, addr string }{{"mixed proxy", net.JoinHostPort(mixed, strconv.Itoa(c.MixedPort))}, {"controller", c.ExternalController}, {"Snell server", c.SnellServer.address()}, {"self-managed device server", c.deviceBind()}}
	for _, owner := range endpoints {
		if ponteListenerOverlap(target, owner.addr) {
			return fmt.Errorf("Ponte bridge %q overlaps the Open Surge %s listener %s", name, owner.name, owner.addr)
		}
	}
	for addr := range c.byListener {
		if ponteListenerOverlap(target, addr) {
			return fmt.Errorf("Ponte bridge %q overlaps Open Surge TCP port forwarding at %s", name, addr)
		}
	}
	return nil
}

// Wildcard TCP listeners may be dual-stack. For an unresolved listener name on
// the same port require an unambiguous bind address; offline profile validation
// must not perform DNS or assume which address the OS will choose on restart.
func ponteListenerOverlap(target netip.AddrPort, listen string) bool {
	host, service, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || uint16(port) != target.Port() {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return target.Addr() == netip.MustParseAddr("127.0.0.1") || target.Addr() == netip.IPv6Loopback()
	}
	ip, err := netip.ParseAddr(host)
	return err != nil || ip.Unmap().IsUnspecified() || ip.Unmap().WithZone("") == target.Addr().WithZone("")
}
func (c *CoreConfig) dialPonteBridge(ctx context.Context, network, address, name string) (net.Conn, error) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		peer, e := netip.ParseAddrPort(addr)
		if e != nil || !peer.Addr().Unmap().IsLoopback() {
			return nil, fmt.Errorf("Ponte bridge requires a loopback relay")
		}
		d := new(net.Dialer)
		return d.DialContext(ctx, network, addr)
	}
	p := c.policies[name]
	return c.dialProxyTransport(ctx, network, address, p, dial)
}
func (c *CoreConfig) ponteBridgeForHost(name string) string {
	if c.Ponte.HostnameBridge != "" {
		return c.Ponte.HostnameBridge
	}
	return c.Ponte.DeviceBridges[normalizedHost(name)]
}

func (c *CoreConfig) bridgeEndpoint(name string) string {
	p := c.policies[name]
	return net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
}
func (c *CoreConfig) localPonteDevice(name string) bool {
	return c.Ponte.LocalName != "" && strings.EqualFold(c.Ponte.LocalName, name)
}

func ponteHost(host string) (string, bool) {
	return strings.CutSuffix(normalizedHost(host), ".sgponte")
}

func (c *CoreConfig) ponteAddress(name string) (netip.Addr, error) {
	if c.localPonteDevice(name) {
		return netip.MustParseAddr("127.0.0.1"), nil
	}
	if c.ponteBridgeForHost(name) != "" {
		return netip.Addr{}, fmt.Errorf("Ponte host %q resolves inside the original Surge client", name)
	}
	return netip.Addr{}, fmt.Errorf("Ponte device %q requires a configured original Surge bridge or a registered device", name)
}

// The HTTP debugger has its own process and can start after the core. Reserve
// the exact socket while it runs so both UI and direct API reloads see it.
func (c *CoreConfig) checkPonteDebugPort(port int) error {
	if port == 0 {
		return nil
	}
	conflicts := func(name string) bool {
		p, ok := c.policies[name]
		if !ok || p.Port != port {
			return false
		}
		ip, err := netip.ParseAddr(p.Server)
		return err == nil && ip.Unmap() == netip.MustParseAddr("127.0.0.1")
	}
	if name := c.Ponte.HostnameBridge; conflicts(name) {
		return fmt.Errorf("Ponte bridge %q overlaps the Open Surge HTTP debugger", name)
	}
	for _, name := range c.Ponte.DeviceBridges {
		if conflicts(name) {
			return fmt.Errorf("Ponte bridge %q overlaps the Open Surge HTTP debugger", name)
		}
	}
	return nil
}
func (r *Runtime) registerDebugListener(mux *http.ServeMux) {
	mux.HandleFunc("PUT /debug-listener/{id}", func(w http.ResponseWriter, req *http.Request) {
		var b struct{ Port int }
		if err := readBody(w, req, &b); err != nil {
			bad(w, err)
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.closed || b.Port < 1 || b.Port > 65535 {
			bad(w, fmt.Errorf("invalid debugger listener"))
			return
		}
		if err := r.config.checkPonteDebugPort(b.Port); err != nil {
			bad(w, err)
			return
		}
		id := req.PathValue("id")
		if r.debugListenerID != "" && r.debugListenerID != id {
			bad(w, fmt.Errorf("the previous debugger session is still closing"))
			return
		}
		r.debugListenerID = id
		r.debugListenerPort = b.Port
		reply(w, 200, object{})
	})
	mux.HandleFunc("DELETE /debug-listener/{id}", func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.debugListenerID == req.PathValue("id") {
			r.debugListenerID = ""
			r.debugListenerPort = 0
		}
		reply(w, 200, object{})
	})
}
