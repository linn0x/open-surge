package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type routeDial func(ctx context.Context, network, address, source string) (net.Conn, error)
type inboundClientKey struct{}

type proxyCopyBuffer [32 * 1024]byte
type proxyCopyPool struct{ buffers sync.Pool }

func (p *proxyCopyPool) Get() []byte  { return p.buffers.Get().(*proxyCopyBuffer)[:] }
func (p *proxyCopyPool) Put(b []byte) { p.buffers.Put((*proxyCopyBuffer)(b)) }

var relayCopyPool = proxyCopyPool{buffers: sync.Pool{New: func() any { return new(proxyCopyBuffer) }}}

// A large fixed-size download can use larger socket reads and writes. Tunnels
// and small HTTP responses retain their smaller pooled buffers.
type httpBulkBuffer [128 * 1024]byte
type httpBulkPool struct{ buffers sync.Pool }

func (p *httpBulkPool) Get() []byte  { return p.buffers.Get().(*httpBulkBuffer)[:] }
func (p *httpBulkPool) Put(b []byte) { p.buffers.Put((*httpBulkBuffer)(b)) }

var bulkCopyPool = httpBulkPool{buffers: sync.Pool{New: func() any { return new(httpBulkBuffer) }}}

var clientReaderPool = sync.Pool{New: func() any { return bufio.NewReader(nil) }}

// clientConn keeps the byte peeked by the multiplexer available to the protocol parser.
type clientConn struct {
	net.Conn
	reader   *bufio.Reader
	remove   func()
	once     sync.Once
	refs     atomic.Int32
	closed   atomic.Bool
	httpPool httpClientPool
}

func (c *clientConn) acquireReader() bool {
	for {
		v := c.refs.Load()
		if v <= 0 || c.closed.Load() {
			return false
		}
		if c.refs.CompareAndSwap(v, v+1) {
			return true
		}
	}
}
func (c *clientConn) releaseReader() {
	if c.refs.Add(-1) == 0 && c.reader != nil {
		c.reader.Reset(nil)
		clientReaderPool.Put(c.reader)
		c.reader = nil
	}
}
func (c *clientConn) firstByte() (byte, error) {
	if !c.acquireReader() {
		return 0, net.ErrClosed
	}
	defer c.releaseReader()
	b, err := c.reader.Peek(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}
func (c *clientConn) Read(b []byte) (int, error) {
	if !c.acquireReader() {
		return 0, net.ErrClosed
	}
	defer c.releaseReader()
	return c.reader.Read(b)
}
func (c *clientConn) Close() error {
	var err error
	c.once.Do(func() {
		c.closed.Store(true)
		c.remove()
		err = c.Conn.Close()
		c.releaseReader()
	})
	return err
}
func (c *clientConn) CloseWrite() error { return halfClose(c.Conn) }

type httpHandoff struct {
	addr  net.Addr
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (h *httpHandoff) Addr() net.Addr { return h.addr }
func (h *httpHandoff) Close() error   { h.once.Do(func() { close(h.done) }); return nil }
func (h *httpHandoff) Accept() (net.Conn, error) {
	select {
	case <-h.done:
		return nil, net.ErrClosed
	case c := <-h.conns:
		return c, nil
	}
}

type httpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f httpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func serveRuntimeMixed(ctx context.Context, listener net.Listener, rt *Runtime) error {
	return serveMixedProxy(ctx, listener, rt.Dial, rt, rt.localScripts)
}

func serveMixed(ctx context.Context, listener net.Listener, dial routeDial, scripts ...func(*url.URL) *CoreConfig) error {
	return serveMixedProxy(ctx, listener, dial, nil, scripts...)
}

func serveMixedProxy(ctx context.Context, listener net.Listener, dial routeDial, rt *Runtime, scripts ...func(*url.URL) *CoreConfig) error {
	ctx, cancel := context.WithCancel(ctx)
	var flowToken []byte
	if rt != nil {
		flowToken = rt.flowToken
	}
	handoff := &httpHandoff{addr: listener.Addr(), conns: make(chan net.Conn), done: make(chan struct{})}
	var active sync.Map
	var workers sync.WaitGroup
	forward := &httputil.ReverseProxy{
		BufferPool: &relayCopyPool,
		Rewrite: func(proxy *httputil.ProxyRequest) {
			// The authority in an absolute proxy target wins over a conflicting Host header.
			proxy.Out.Host = proxy.Out.URL.Host
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Proxy connection failed", http.StatusBadGateway)
		},
		// SSE and unknown-length bodies always flush immediately in ReverseProxy.
		// For known lengths, coalesce small writes but deliver slow streams
		// promptly even when the first body byte hasn't arrived yet.
		FlushInterval: time.Millisecond,
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				handleConnect(ctx, w, r, dial)
				return
			}
			if !r.URL.IsAbs() || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" || r.URL.User != nil {
				http.Error(w, "Expected an absolute HTTP proxy target", http.StatusBadRequest)
				return
			}
			requestCtx := withRouteProtocol(context.WithValue(r.Context(), inboundKey{}, "HTTP"), "HTTP")
			requestCtx = context.WithValue(requestCtx, httpInfoKey{}, httpInfo{URL: r.URL.String(), Agent: r.UserAgent()})
			client := requestCtx.Value(inboundClientKey{}).(*clientConn)
			source := r.RemoteAddr
			var cfg *CoreConfig
			if len(scripts) > 0 {
				cfg = scripts[0](r.URL)
			}
			handler := *forward
			handler.ModifyResponse = func(resp *http.Response) error {
				if resp.ContentLength >= int64(len(httpBulkBuffer{})) {
					handler.BufferPool = &bulkCopyPool
				}
				return nil
			}
			poolable := !r.Close && r.URL.Scheme == "http" && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				(r.Body == nil || r.Body == http.NoBody) && r.Header.Get("Upgrade") == ""
			if rt != nil && cfg == nil && poolable {
				handler.Transport = httpRoundTripFunc(func(out *http.Request) (*http.Response, error) {
					return client.httpPool.roundTrip(out, rt, source)
				})
			} else {
				// These requests retain a dedicated upstream with their own route,
				// source and cancellation for both dialing and protocol upgrades.
				outbound := &http.Transport{
					DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
						return dial(requestCtx, network, address, source)
					},
					DisableCompression:    true,
					TLSHandshakeTimeout:   10 * time.Second,
					ExpectContinueTimeout: time.Second,
				}
				defer outbound.CloseIdleConnections()
				handler.Transport = outbound
				if cfg != nil {
					handler.Transport = localHTTPTransport{cfg, outbound}
				}
			}
			handler.ServeHTTP(w, r.WithContext(requestCtx))
		}),
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, inboundClientKey{}, c.(*clientConn))
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			if rt != nil && (state == http.StateClosed || state == http.StateHijacked) {
				c.(*clientConn).httpPool.close()
			}
		},
		ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 128 << 10,
	}
	httpDone := make(chan struct{})
	go func() { defer close(httpDone); _ = srv.Serve(handoff) }()
	stopAccept := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer func() {
		cancel()
		stopAccept()
		_ = listener.Close()
		_ = handoff.Close()
		active.Range(func(k, _ any) bool { _ = k.(*clientConn).Close(); return true })
		_ = srv.Close()
		<-httpDone
		workers.Wait()
	}()
	for {
		raw, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		r := clientReaderPool.Get().(*bufio.Reader)
		r.Reset(raw)
		client := &clientConn{Conn: raw, reader: r}
		client.refs.Store(1)
		client.remove = func() { active.Delete(client) }
		active.Store(client, struct{}{})
		workers.Add(1)
		go func() {
			defer workers.Done()
			_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
			first, err := client.firstByte()
			if err != nil {
				_ = client.Close()
				return
			}
			if first == 5 {
				defer client.Close()
				handleSOCKS(ctx, client, dial, flowToken, rt)
				return
			}
			_ = client.SetReadDeadline(time.Time{})
			select {
			case handoff.conns <- client:
			case <-ctx.Done():
				_ = client.Close()
			case <-handoff.done:
				_ = client.Close()
			}
		}()
	}
}

func handleConnect(lifetime context.Context, w http.ResponseWriter, r *http.Request, dial routeDial) {
	host, portText, err := net.SplitHostPort(r.Host)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if err != nil || portErr != nil || port == 0 || host == "" {
		http.Error(w, "Expected CONNECT host:port", http.StatusBadRequest)
		return
	}
	ctx := context.WithValue(r.Context(), httpInfoKey{}, httpInfo{Agent: r.UserAgent()})
	upstream, err := dial(withRouteProtocol(context.WithValue(ctx, inboundKey{}, "CONNECT"), "HTTPS"), "tcp", net.JoinHostPort(host, portText), r.RemoteAddr)
	if err != nil {
		http.Error(w, "Proxy connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "Unable to establish tunnel", http.StatusInternalServerError)
		return
	}
	defer client.Close()
	if _, err = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	if err = rw.Flush(); err != nil {
		return
	}
	// A half-close cancels net/http’s request context after hijacking. The tunnel still owes the client its remaining response.
	relay(lifetime, client, rw.Reader, upstream)
}

func halfClose(conn net.Conn) error {
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return conn.Close()
}

// Both directions can still carry data after the other side half-closes its write half.
func relay(ctx context.Context, client net.Conn, input io.Reader, upstream net.Conn) {
	shutdown := func() { _ = upstream.Close(); _ = client.Close() }
	stop := context.AfterFunc(ctx, shutdown)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := relayCopyPool.Get()
		defer relayCopyPool.Put(buf)
		// A hijacked HTTP connection supplies a bufio.Reader. Its WriteTo
		// can drain uploads in 4 KiB writes, bypassing the relay's buffer.
		// Reading through it still forwards any already-buffered tunnel bytes.
		if _, buffered := input.(*bufio.Reader); buffered {
			input = struct{ io.Reader }{input}
		}
		if _, err := io.CopyBuffer(upstream, input, buf); err != nil {
			shutdown()
			return
		}
		if err := halfClose(upstream); err != nil {
			_ = upstream.Close()
		}
	}()
	if pending, ok := upstream.(interface{ waitForFastOpenWrite() }); ok {
		// A sidecar sends its proxy greeting through the upload goroutine.
		// Reading a Darwin preconnect socket first would send a data-less SYN.
		pending.waitForFastOpenWrite()
	}
	buf := relayCopyPool.Get()
	_, err := io.CopyBuffer(client, upstream, buf)
	relayCopyPool.Put(buf)
	if err != nil {
		shutdown()
	} else {
		_ = halfClose(client)
	}
	<-done
}

type socksAddr struct {
	host string
	port uint16
}

func (a socksAddr) String() string { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }

func readSocksAddr(r io.Reader, typ byte) (socksAddr, error) {
	var address socksAddr
	var buf [255]byte
	var n int
	switch typ {
	case 1:
		n = net.IPv4len
	case 4:
		n = net.IPv6len
	case 3:
		if _, err := io.ReadFull(r, buf[:1]); err != nil {
			return address, err
		}
		n = int(buf[0])
		if n == 0 {
			return address, errors.New("empty hostname")
		}
	default:
		return address, errors.New("unknown SOCKS address type")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return address, err
	}
	if typ == 3 {
		address.host = string(buf[:n])
		if strings.ContainsAny(address.host, "\x00\r\n:/[]") {
			return address, errors.New("invalid hostname")
		}
	} else {
		address.host = net.IP(buf[:n]).String()
	}
	if _, err := io.ReadFull(r, buf[:2]); err != nil {
		return address, err
	}
	address.port = binary.BigEndian.Uint16(buf[:2])
	return address, nil
}

func (a socksAddr) appendTo(buf []byte) []byte {
	ip := net.ParseIP(a.host)
	switch {
	case ip.To4() != nil:
		buf = append(buf, 1)
		buf = append(buf, ip.To4()...)
	case ip.To16() != nil:
		buf = append(buf, 4)
		buf = append(buf, ip.To16()...)
	default:
		buf = append(buf, 3, byte(len(a.host)))
		buf = append(buf, a.host...)
	}
	return binary.BigEndian.AppendUint16(buf, a.port)
}

func localSOCKSAddress(addr net.Addr) socksAddr {
	host, port, err := net.SplitHostPort(addr.String())
	p, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || net.ParseIP(host) == nil {
		return socksAddr{"0.0.0.0", 0}
	}
	return socksAddr{host, uint16(p)}
}

func socksReply(c net.Conn, code byte, addr net.Addr) error {
	address := socksAddr{"0.0.0.0", 0}
	if addr != nil {
		address = localSOCKSAddress(addr)
	}
	_, err := c.Write(address.appendTo([]byte{5, code, 0}))
	return err
}

func socksError(err error) byte {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return 5
	case errors.Is(err, syscall.ENETUNREACH):
		return 3
	case errors.Is(err, syscall.EHOSTUNREACH):
		return 4
	case errors.Is(err, context.DeadlineExceeded):
		return 6
	case errors.Is(err, ErrRejected):
		return 2
	default:
		return 1
	}
}

func handleSOCKS(ctx context.Context, client *clientConn, dial routeDial, flowToken []byte, rt *Runtime) {
	var buf [255]byte
	if _, err := io.ReadFull(client, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	n := int(buf[1])
	if _, err := io.ReadFull(client, buf[:n]); err != nil {
		return
	}
	method := byte(255)
	for _, m := range buf[:n] {
		if m == 0 {
			method = 0
			break
		}
		if (m == enhancedDNSMethod && rt != nil || m == enhancedHostnameMethod || (m == enhancedSOCKSMethod && method != enhancedHostnameMethod)) && len(flowToken) > 0 &&
			loopbackEndpoint(client.LocalAddr()) && loopbackEndpoint(client.RemoteAddr()) {
			method = m
		}
	}
	if _, err := client.Write([]byte{5, method}); err != nil || method == 255 {
		return
	}
	if method == enhancedDNSMethod {
		rt.serveDNSRewrites(client, flowToken)
		return
	}
	inbound := "SOCKS5"
	var hostname string
	if method == enhancedSOCKSMethod || method == enhancedHostnameMethod {
		original, err := authenticateEnhancedFlow(client, flowToken, method)
		if err != nil {
			_, _ = client.Write([]byte{1, 1})
			return
		}
		if _, err := client.Write([]byte{1, 0}); err != nil {
			return
		}
		ctx = context.WithValue(ctx, enhancedFlowKey{}, original)
		hostname = original.hostname
		inbound = "Enhanced Mode"
	}
	ctx = context.WithValue(ctx, inboundKey{}, inbound)
	if _, err := io.ReadFull(client, buf[:4]); err != nil || buf[0] != 5 || buf[2] != 0 {
		return
	}
	command, typ := buf[1], buf[3]
	dest, err := readSocksAddr(client, typ)
	if err != nil {
		_ = socksReply(client, 8, nil)
		return
	}
	_ = client.SetDeadline(time.Time{})
	switch command {
	case enhancedDNSLease:
		if rt == nil || method != enhancedHostnameMethod || typ != 1 || dest.host != "0.0.0.0" || dest.port != 0 || !rt.virtualDNS.acquireLease() {
			_ = socksReply(client, 7, nil)
			return
		}
		defer rt.virtualDNS.releaseLease()
		if socksReply(client, 0, nil) == nil {
			var one [1]byte
			_, _ = client.Read(one[:])
		}
	case 1:
		if dest.port == 0 {
			_ = socksReply(client, 1, nil)
			return
		}
		var input io.Reader = client
		acknowledged := false
		if method == enhancedHostnameMethod {
			if hostname != "" && (typ == 1 || typ == 4) {
				ctx = withRouteHostname(ctx, hostname)
			}
			if dest.port == 443 && rt.needsRouteSNI() {
				// The provider opens the NE flow after CONNECT. Let the app
				// send its hello before choosing an upstream. Any subsequent
				// dial failure closes the tunnel, without injecting SOCKS bytes.
				if socksReply(client, 0, nil) != nil {
					return
				}
				acknowledged = true
				var sni string
				sni, input = inspectEnhancedHello(client)
				if sni != "" {
					ctx = withRouteSNI(ctx, sni)
				}
			}
		}
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		up, err := dial(withRouteProtocol(dialCtx, "TCP"), "tcp", dest.String(), client.RemoteAddr().String())
		cancel()
		if err != nil {
			if !acknowledged {
				_ = socksReply(client, socksError(err), nil)
			}
			return
		}
		defer up.Close()
		if !acknowledged && socksReply(client, 0, up.LocalAddr()) != nil {
			return
		}
		relay(ctx, client, input, up)
	case 3:
		ids := new(quicTracker)
		if rt != nil {
			ids = &rt.quicIDs
		}
		serveUDPAssociation(ctx, client, dest, dial, ids)
	default:
		_ = socksReply(client, 7, nil)
	}
}
