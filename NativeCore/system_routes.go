package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"net.opensurge/core/internal/splitroute"
)

type splitCarrierKey struct{}
type splitCarrier func(context.Context, string, string) (net.Conn, error)
type systemRouteRequest struct {
	Hosts                        []string
	Egress, Policy, HelperCDHash string
}
type routeInstance struct {
	id, path, policy, egress string
	targets                  []netip.Addr
	iface, source            string
	listener                 net.Listener
	conn                     net.Conn
	cancel                   context.CancelFunc
	done                     chan struct{}
}
type systemRoutes struct {
	mu      sync.Mutex
	current *routeInstance
	sealed  bool
}

func (m *systemRoutes) status() object {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil {
		return object{"state": "off"}
	}
	return m.current.status()
}
func (s *routeInstance) status() object {
	state := "awaiting-authorization"
	if s.conn != nil {
		state = "preparing"
	}
	if s.iface != "" {
		state = "active"
	}
	return object{"state": state, "id": s.id, "socket": s.path, "policy": s.policy, "egress": s.egress, "hosts": s.targets, "interface": s.iface, "source": s.source}
}
func (m *systemRoutes) stop(id string, seal bool) error { _, err := m.stopInfo(id, seal); return err }
func (m *systemRoutes) stopInfo(id string, seal bool) (bool, error) {
	m.mu.Lock()
	m.sealed = m.sealed || seal
	s := m.current
	if s == nil {
		m.mu.Unlock()
		return false, nil
	}
	if id != "" && s.id != id {
		m.mu.Unlock()
		return false, errors.New("route session changed")
	}
	connected := s.conn != nil
	s.cancel()
	s.listener.Close()
	if s.conn != nil {
		s.conn.Close()
	}
	m.mu.Unlock()
	<-s.done
	return connected, nil
}
func routePolicyAllowed(p PolicyConfig) bool {
	ip, err := netip.ParseAddr(p.Server)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsLoopback() && p.DialerProxy == "" && (p.Type == "socks5" || p.Type == "http")
}
func (r *Runtime) routeOptions() object {
	r.mu.RLock()
	opts := []string{}
	for _, p := range r.config.policies {
		if routePolicyAllowed(p) {
			opts = append(opts, p.Name)
		}
	}
	r.mu.RUnlock()
	sort.Strings(opts)
	options := r.routes.status()
	options["policies"] = append([]string{"DIRECT"}, opts...)
	var names []string
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if _, err := splitroute.Physical(i.Name); err == nil {
			names = append(names, i.Name)
		}
	}
	options["interfaces"] = names
	return options
}
func (r *Runtime) registerSystemRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /gateway/system-routes", func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, r.routeOptions()) })
	mux.HandleFunc("POST /gateway/system-routes/start", func(w http.ResponseWriter, req *http.Request) {
		var options systemRouteRequest
		if err := readBody(w, req, &options); err != nil {
			bad(w, err)
			return
		}
		codeHash, e := hex.DecodeString(options.HelperCDHash)
		if e != nil || len(codeHash) != 20 {
			bad(w, errors.New("the host build does not have a pinned route-helper identity"))
			return
		}
		plan, err := splitroute.Parse(options.Hosts, options.Egress)
		if err != nil {
			bad(w, err)
			return
		}
		iface, err := splitroute.Physical(plan.Egress)
		if err != nil {
			bad(w, err)
			return
		}
		r.mu.RLock()
		cfg := r.config
		p, proxy := cfg.policies[options.Policy]
		if r.closed {
			err = net.ErrClosed
		} else if options.Policy != "DIRECT" && (!proxy || !routePolicyAllowed(p) || plan.Includes(netip.MustParseAddr(p.Server))) {
			err = errors.New("select DIRECT or a fixed HTTP/SOCKS5 proxy whose numeric IPv4 address is outside the target list")
		} else {
			dial := routeEgress(plan, options.Policy, cfg, scopedSplitCarrier(iface))
			var prepared object
			prepared, err = r.routes.start(plan, options.Policy, dial, func(c net.Conn) bool { return adminRoutePeer(c, options.HelperCDHash) })
			r.mu.RUnlock()
			if err != nil {
				bad(w, err)
			} else {
				reply(w, 200, prepared)
			}
			return
		}
		r.mu.RUnlock()
		bad(w, err)
	})
	mux.HandleFunc("POST /gateway/system-routes/stop/{id}", func(w http.ResponseWriter, req *http.Request) {
		connected, err := r.routes.stopInfo(req.PathValue("id"), false)
		if err != nil {
			bad(w, err)
			return
		}
		reply(w, 200, object{"state": "off", "helperConnected": connected})
	})
}
func routeEgress(p splitroute.Plan, policy string, cfg *CoreConfig, scoped splitCarrier) routeDial {
	carrier := splitCarrier(func(ctx context.Context, network, address string) (net.Conn, error) {
		ip, err := netip.ParseAddrPort(address)
		if err != nil || !ip.Addr().Is4() || !ip.Addr().IsGlobalUnicast() || ip.Addr().IsLoopback() {
			return nil, errors.New("expected a numeric unicast IPv4 egress endpoint")
		}
		if policy != "DIRECT" && p.Includes(ip.Addr()) {
			return nil, errors.New("proxy carrier overlaps selected hosts")
		}
		return scoped(ctx, network, address)
	})
	return func(ctx context.Context, network, address, _ string) (net.Conn, error) {
		target, err := netip.ParseAddrPort(address)
		if err != nil || !p.Includes(target.Addr()) || !slices.Contains([]string{"tcp", "udp"}, network) {
			return nil, errors.New("outside the selected system routes")
		}
		return cfg.Dial(context.WithValue(ctx, splitCarrierKey{}, carrier), network, address, policy)
	}
}
func (m *systemRoutes) start(p splitroute.Plan, policy string, dial routeDial, verify func(net.Conn) bool) (object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sealed {
		return nil, net.ErrClosed
	}
	if m.current != nil {
		return nil, errors.New("stop the current system route session first")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	birth, err := currentCoreBirth()
	if err != nil {
		return nil, err
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "osroutes-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "gateway")
	ln, err := net.Listen("unix", path)
	if err != nil {
		os.Remove(dir)
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &routeInstance{id: hex.EncodeToString(token), path: path, policy: policy, egress: p.Egress, targets: p.Targets, listener: ln, cancel: cancel, done: make(chan struct{})}
	m.current = s
	hosts := make([]string, len(p.Targets))
	for i, v := range p.Targets {
		hosts[i] = v.String()
	}
	approval := splitroute.Approval{Session: s.id, Policy: policy, Egress: p.Egress, Hosts: hosts}
	prepared := s.status()
	prepared["publicKey"] = hex.EncodeToString(pub)
	prepared["coreStart"] = birth
	go func() {
		defer func() {
			cancel()
			ln.Close()
			os.RemoveAll(dir)
			m.mu.Lock()
			if m.current == s {
				m.current = nil
			}
			close(s.done)
			m.mu.Unlock()
		}()
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			if !verify(c) {
				c.Close()
				continue
			}
			m.mu.Lock()
			if ctx.Err() != nil {
				m.mu.Unlock()
				c.Close()
				return
			}
			s.conn = c
			m.mu.Unlock()
			defer c.Close()
			ln.Close()
			if e := splitroute.AuthorizeHelper(c, approval, priv); e != nil {
				return
			}
			c.SetReadDeadline(time.Now().Add(3 * time.Minute))
			name, ip, err := readRouteHello(c)
			if err != nil {
				return
			}
			c.SetReadDeadline(time.Time{})
			m.mu.Lock()
			if ctx.Err() != nil {
				m.mu.Unlock()
				return
			}
			c.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, e := c.Write([]byte{'A'}); e != nil {
				m.mu.Unlock()
				return
			}
			c.SetWriteDeadline(time.Time{})
			s.iface = name
			s.source = ip.String()
			m.mu.Unlock()
			servePacketPeer(ctx, c, dial, nil, nil)
			return
		}
	}()
	return prepared, nil
}
func readRouteHello(r io.Reader) (string, netip.Addr, error) {
	// Read only the handshake, leaving any already queued first IP frame intact.
	var line bytes.Buffer
	var b [1]byte
	for line.Len() < 80 {
		if _, e := io.ReadFull(r, b[:]); e != nil {
			return "", netip.Addr{}, e
		}
		if b[0] == '\n' {
			return splitroute.ParseHello(line.String())
		}
		line.WriteByte(b[0])
	}
	return "", netip.Addr{}, fmt.Errorf("oversized route helper handshake")
}
