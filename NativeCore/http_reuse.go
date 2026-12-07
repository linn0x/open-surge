package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"
)

// Each inbound HTTP/1 connection owns at most one origin transport. A change
// of authority, routed destination or config generation retires the previous
// origin; a subsequent request still needs its own routing and flow record.
type httpClientPool struct {
	mu        sync.Mutex
	closed    bool
	stop      func() bool
	cfg       *CoreConfig
	authority string
	address   string
	transport *http.Transport
}

func (p *httpClientPool) close() {
	p.mu.Lock()
	p.closed = true
	stop := p.stop
	p.stop = nil
	t := p.transport
	p.transport = nil
	p.mu.Unlock()
	if stop != nil {
		stop()
	}
	if t != nil {
		t.CloseIdleConnections()
	}
}

func (p *httpClientPool) forOrigin(cfg *CoreConfig, authority, address string, lifetime context.Context) (*http.Transport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if p.stop == nil {
		p.stop = context.AfterFunc(lifetime, p.close)
	}
	if p.transport != nil {
		if p.cfg == cfg && p.authority == authority && p.address == address {
			return p.transport, nil
		}
		p.transport.CloseIdleConnections()
	}
	p.cfg, p.authority, p.address = cfg, authority, address
	p.transport = &http.Transport{
		DisableCompression: true, MaxIdleConns: 1, MaxConnsPerHost: 1,
		IdleConnTimeout: 30 * time.Second, ExpectContinueTimeout: time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			ctx, cancel := context.WithCancel(ctx)
			stop := context.AfterFunc(lifetime, cancel)
			defer func() { stop(); cancel() }()
			conn, err := cfg.directDial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &httpOriginConn{Conn: conn}, nil
		},
	}
	return p.transport, nil
}

func (p *httpClientPool) roundTrip(req *http.Request, r *Runtime, source string) (*http.Response, error) {
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "80"
	}
	address := net.JoinHostPort(host, port)
	if ascii, err := httpguts.PunycodeHostPort(address); err == nil {
		address = ascii
	}
	plan, err := r.planDial(req.Context(), "tcp", address, source)
	if err != nil {
		return nil, err
	}
	defer plan.done()
	if !canPoolHTTP(plan) {
		return freshHTTPResponse(req, plan)
	}
	t, err := p.forOrigin(plan.cfg, req.URL.Host, plan.decision.Address, r.lifetime)
	if err != nil {
		_, _ = plan.track(nil, err)
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(plan.ctx, cancel)
	defer stop()

	var lease *httpFlowLease
	var bindErr error
	registered := false
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		// Only the plain HTTP/1 transport created above can call this hook.
		wire := info.Conn.(*httpOriginConn)
		if lease == nil {
			lease = &httpFlowLease{Conn: wire.Conn, cancel: cancel, flow: plan.flow}
			if _, bindErr = plan.track(lease, nil); bindErr != nil {
				_ = wire.Close()
				cancel()
				return
			}
			registered = true
		} else {
			// net/http may retry an idempotent request after an idle peer
			// closes. Charge both attempts to the same logical request.
			r.mu.Lock()
			plan.flow.setRemoteIP(wire)
			r.mu.Unlock()
		}
		if !lease.bind(wire) {
			bindErr = net.ErrClosed
			_ = wire.Close()
			cancel()
		}
	}, PutIdleConn: func(error) {
		// net/http calls this before its read loop starts the next idle
		// Peek. No blocked idle read should hold the completed flow open.
		lease.releaseWire()
	}}
	resp, err := t.RoundTrip(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	p.mu.Lock()
	retired := t != p.transport
	p.mu.Unlock()
	if retired {
		t.CloseIdleConnections()
	}
	if !registered {
		cancel()
		if resp != nil {
			resp.Body.Close()
		}
		if bindErr != nil {
			return nil, bindErr
		}
		if err == nil {
			err = errors.New("HTTP origin connection was not acquired")
		}
		_, _ = plan.track(nil, err)
		return nil, err
	}
	if err != nil || bindErr != nil {
		if resp != nil {
			resp.Body.Close()
		}
		_ = plan.flow.Close()
		if bindErr != nil {
			return nil, bindErr
		}
		return nil, err
	}
	return finishHTTPBody(resp, plan.flow)
}

// A Smart group, a managed peer, a tunneled carrier or
// a dynamic DNS script can change the effective destination on each dial.
func canPoolHTTP(plan *dialPlan) bool {
	d := plan.decision
	if d.Leaf != "DIRECT" || len(d.Chain) == 0 || d.Chain[len(d.Chain)-1] != "DIRECT" ||
		plan.ctx.Value(splitCarrierKey{}) != nil || plan.ctx.Value(forwardListenerKey{}) != nil {
		return false
	}
	for _, member := range d.Chain[:len(d.Chain)-1] {
		if plan.cfg.smartGroups[member] != nil {
			return false
		}
	}
	host, _, err := net.SplitHostPort(d.Address)
	if err != nil {
		return false
	}
	name := normalizedHost(host)
	if _, special := ponteHost(name); special || strings.HasSuffix(name, ".opensurge-device") {
		return false
	}
	for _, m := range plan.cfg.mappings {
		if (!m.wildcard && m.suffix == name) || (m.wildcard && strings.HasSuffix(name, "."+m.suffix)) {
			return m.script == ""
		}
	}
	return true
}

func freshHTTPResponse(req *http.Request, plan *dialPlan) (*http.Response, error) {
	// Only one connection may consume a plan that selected a policy or script.
	conn, err := plan.fresh()
	if err != nil {
		return nil, err
	}
	t := &http.Transport{
		DisableCompression: true, ExpectContinueTimeout: time.Second,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	defer t.CloseIdleConnections()
	resp, err := t.RoundTrip(req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return finishHTTPBody(resp, conn)
}

type httpFlowBody struct {
	io.ReadCloser
	finish io.Closer
}

func finishHTTPBody(resp *http.Response, finish io.Closer) (*http.Response, error) {
	// Explicit Upgrade requests use the tunnel path. A spontaneous 101 would
	// leave a hijacked connection behind when ReverseProxy rejects the reply.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = finish.Close()
		return nil, errors.New("unexpected HTTP protocol upgrade")
	}
	if resp.Body == http.NoBody {
		_ = finish.Close()
	} else {
		resp.Body = &httpFlowBody{ReadCloser: resp.Body, finish: finish}
	}
	return resp, nil
}

func (b *httpFlowBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	if err != nil {
		_ = b.finish.Close()
	}
	return n, err
}
func (b *httpFlowBody) Close() error {
	err := b.ReadCloser.Close()
	_ = b.finish.Close()
	return err
}

// The HTTP/1 transport has one read loop per connection. A blocked idle Peek
// becomes the next request's first read when GotConn binds its lease. The
// flow's existing I/O barrier then covers both that read and all later I/O.
type httpOriginConn struct {
	net.Conn
	mu        sync.Mutex
	flow      *flow
	reading   bool
	readOwner *flow
}

func (c *httpOriginConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	c.reading = true
	if c.flow != nil && c.flow.startIO() {
		c.readOwner = c.flow
	}
	c.mu.Unlock()
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	f := c.readOwner
	c.readOwner, c.reading = nil, false
	c.mu.Unlock()
	if f != nil {
		if n > 0 {
			f.down.Add(int64(n))
			atomic.AddInt64(&f.runtime.down, int64(n))
		}
		f.ioPending.Done()
	}
	return n, err
}

func (c *httpOriginConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	f := c.flow
	active := f != nil && f.startIO()
	c.mu.Unlock()
	if !active {
		return 0, net.ErrClosed
	}
	defer f.ioPending.Done()
	n, err := c.Conn.Write(b)
	if n > 0 {
		f.up.Add(int64(n))
		atomic.AddInt64(&f.runtime.up, int64(n))
	}
	return n, err
}

// Closing a logical flow cancels only its request. An old controller handle
// can safely be closed after the physical socket has been lent to a new flow.
type httpFlowLease struct {
	net.Conn
	mu     sync.Mutex
	cancel context.CancelFunc
	flow   *flow
	wire   *httpOriginConn
	closed bool
}

func (l *httpFlowLease) detachLocked() {
	if w := l.wire; w != nil {
		w.mu.Lock()
		if w.flow == l.flow {
			w.flow = nil
		}
		w.mu.Unlock()
		l.wire = nil
	}
}
func (l *httpFlowLease) releaseWire() {
	l.mu.Lock()
	l.detachLocked()
	l.mu.Unlock()
}

func (l *httpFlowLease) bind(w *httpOriginConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.detachLocked()
	w.mu.Lock()
	if w.reading && w.readOwner == nil {
		if !l.flow.startIO() {
			w.mu.Unlock()
			return false
		}
		w.readOwner = l.flow
	}
	w.flow = l.flow
	w.mu.Unlock()
	l.wire = w
	return true
}
func (l *httpFlowLease) Close() error {
	l.mu.Lock()
	l.closed = true
	l.detachLocked()
	l.mu.Unlock()
	l.cancel()
	return nil
}
