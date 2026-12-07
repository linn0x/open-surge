package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

type portForward struct {
	Listen string
	Target string
	Policy string
	port   int
}

type forwardListenerKey struct{}

func forwardEndpoint(s string, listen bool) (string, int, error) {
	host, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 || host == "" || strings.ContainsAny(host, " /\\\t\r\n") {
		return "", 0, fmt.Errorf("invalid endpoint %q", s)
	}
	if strings.EqualFold(host, "localhost") && listen {
		host = "127.0.0.1"
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else if listen {
		return "", 0, fmt.Errorf("listen address must be a local IP or localhost: %q", s)
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), int(port), nil
}

func (c *CoreConfig) compileForwards(defined map[string]bool) error {
	c.byListener = make(map[string]portForward, len(c.PortForwarding))
	for _, rule := range c.PortForwarding {
		listen, port, err := forwardEndpoint(rule.Listen, true)
		if err != nil {
			return err
		}
		target, _, err := forwardEndpoint(rule.Target, false)
		if err != nil {
			return err
		}
		if _, exists := c.byListener[listen]; exists {
			return fmt.Errorf("duplicate port forwarding listener %s", listen)
		}
		if rule.Policy != "" && !defined[rule.Policy] && !devicePolicy(rule.Policy) {
			return fmt.Errorf("unknown port forwarding policy %q", rule.Policy)
		}
		rule.Listen, rule.Target, rule.port = listen, target, port
		c.byListener[listen] = rule
	}
	return nil
}

func sameForwardListeners(a, b map[string]portForward) bool {
	if len(a) != len(b) {
		return false
	}
	for addr := range a {
		if _, ok := b[addr]; !ok {
			return false
		}
	}
	return true
}

func bindForwards(cfg *CoreConfig) (map[string]net.Listener, error) {
	bound := make(map[string]net.Listener, len(cfg.byListener))
	for address := range cfg.byListener {
		l, err := net.Listen("tcp", address)
		if err != nil {
			for _, l := range bound {
				l.Close()
			}
			return nil, fmt.Errorf("port forwarding listener %s: %w", address, err)
		}
		bound[address] = l
	}
	return bound, nil
}

func serveForward(ctx context.Context, listen string, listener net.Listener, rt *Runtime) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	var workers sync.WaitGroup
	defer func() { cancel(); stop(); listener.Close(); workers.Wait() }()
	ctx = context.WithValue(ctx, inboundKey{}, "Port Forwarding")
	ctx = context.WithValue(ctx, forwardListenerKey{}, listen)
	ctx = withRouteProtocol(ctx, "TCP")
	log.Printf("TCP port forwarding listening on %s", listen)
	for {
		c, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer c.Close()
			setup, done := context.WithTimeout(ctx, 20*time.Second)
			up, err := rt.Dial(setup, "tcp", "", c.RemoteAddr().String())
			done()
			if err != nil {
				log.Printf("TCP port forwarding on %s: %v", listen, err)
				return
			}
			defer up.Close()
			relay(ctx, c, c, up)
		}()
	}
}

func (c *CoreConfig) forwardDecision(ctx context.Context, input RouteInput, rule portForward, mode string, selections map[string]string) (Decision, error) {
	if rule.Policy == "" {
		return c.Decide(ctx, input, mode, selections)
	}
	chain, err := c.ResolvePolicy(ctx, rule.Policy, input.Host, selections)
	if err != nil {
		return Decision{}, err
	}
	return Decision{Policy: rule.Policy, Leaf: chain[len(chain)-1], Rule: "PortForward", Payload: rule.Listen, RuleIndex: -1, Address: rule.Target, Chain: chain}, nil
}

// Follow direct local redirects to detect a forwarding cycle. Rules or named
// policies on a subsequent listener can instead send the connection off-host.
func (c *CoreConfig) forwardCycle(first portForward, target string) bool {
	seen := map[string]bool{first.Listen: true}
	for {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return false
		}
		if strings.EqualFold(host, "localhost") {
			host = "127.0.0.1"
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		next, ok := c.byListener[net.JoinHostPort(ip.Unmap().String(), port)]
		if !ok && ip.IsLoopback() {
			wildcard := "0.0.0.0"
			if ip.Is6() {
				wildcard = "::"
			}
			next, ok = c.byListener[net.JoinHostPort(wildcard, port)]
		}
		if !ok {
			return false
		}
		if seen[next.Listen] {
			return true
		}
		if next.Policy != "DIRECT" {
			return false
		}
		seen[next.Listen] = true
		target = next.Target
	}
}
