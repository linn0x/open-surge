package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ss "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

var ErrRejected = errors.New("rejected by policy")

type datagramBuf [65535]byte

var datagramPool = sync.Pool{New: func() any { return new(datagramBuf) }}

var tinyGifPayload = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00,
	0x80, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21,
	0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
	0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44,
	0x01, 0x00, 0x3b,
}

type tinyGifConn struct {
	mu     sync.Mutex
	reader *bytes.Reader
	closed bool
}

func newTinyGifConn() net.Conn {
	header := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(tinyGifPayload))
	return &tinyGifConn{reader: bytes.NewReader(append([]byte(header), tinyGifPayload...))}
}

func (c *tinyGifConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.reader.Read(b)
}

func (c *tinyGifConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	return len(b), nil
}

func (c *tinyGifConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *tinyGifConn) CloseWrite() error                { return nil }
func (c *tinyGifConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *tinyGifConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *tinyGifConn) SetDeadline(time.Time) error      { return nil }
func (c *tinyGifConn) SetReadDeadline(time.Time) error  { return nil }
func (c *tinyGifConn) SetWriteDeadline(time.Time) error { return nil }

func ssMethod(p PolicyConfig) (ss.Method, error) {
	switch {
	case slices.Contains(shadowaead.List, p.Cipher):
		return shadowaead.New(p.Cipher, nil, p.Password)
	case slices.Contains(shadowaead_2022.List, p.Cipher):
		return shadowaead_2022.NewWithPassword(p.Cipher, p.Password, time.Now)
	default:
		return nil, fmt.Errorf("unsupported Shadowsocks cipher %q", p.Cipher)
	}
}

func validateOutbound(p PolicyConfig) error {
	return compileOutbound(&p)
}

func compileOutbound(p *PolicyConfig) error {
	if p.VMessAEAD != nil && (p.Type != "vmess" || *p.VMessAEAD && p.AlterID != 0) {
		return errors.New("vmess-aead requires VMess and AEAD cannot be combined with a nonzero alter ID")
	}
	switch p.IPVersion {
	case "", "dual", "v4-only", "v6-only", "prefer-v4", "prefer-v6":
	default:
		return fmt.Errorf("invalid proxy ip-version %q", p.IPVersion)
	}
	if usesXray(*p) {
		_, err := xrayOutbound(*p, "")
		return err
	}
	switch p.Type {
	case "http", "socks5":
		if len(p.Username) > 255 && p.Type == "socks5" || len(p.Password) > 255 && p.Type == "socks5" {
			return errors.New("SOCKS credentials exceed 255 bytes")
		}
		if p.Type == "http" && len(p.ALPN) > 0 && !slices.Contains(p.ALPN, "http/1.1") {
			return errors.New("HTTP/1.1 required for CONNECT proxy")
		}
	case "trojan":
		if p.Password == "" {
			return errors.New("password required")
		}
	case "ss":
		method, err := ssMethod(*p)
		if err != nil {
			return err
		}
		p.ssMethod = method
	case "vmess":
		client, err := p.newVMessClient()
		if err != nil {
			return err
		}
		p.vmessClient = client
	case "vless":
		if p.UUID == "" {
			return errors.New("missing VLESS user ID")
		}
		client, err := vless.NewClient(p.UUID, p.Flow, logger.NOP())
		if err != nil {
			return err
		}
		p.vlessClient = client
	default:
		return advancedValidate(*p)
	}
	return nil
}

func (c *CoreConfig) Dial(ctx context.Context, network, address, leaf string) (net.Conn, error) {
	return c.DialSelected(ctx, network, address, leaf, nil)
}
func (c *CoreConfig) DialSelected(ctx context.Context, network, address, leaf string, sel map[string]string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if name, ok := strings.CutSuffix(normalizedHost(host), ".opensurge-device"); ok && !isRejectPolicy(leaf) {
		return c.dialDevice(ctx, name, network, net.JoinHostPort("127.0.0.1", port))
	}
	if name, ok := ponteHost(host); ok && !isRejectPolicy(leaf) {
		if bridge := c.ponteBridgeForHost(name); !c.localPonteDevice(name) && bridge != "" {
			if !validPonteName(name) {
				return nil, errors.New("invalid Ponte device name")
			}
			return c.dialPonteBridge(ctx, network, net.JoinHostPort(name+".sgponte", port), bridge)
		}
		ip, err := c.ponteAddress(name)
		if err != nil {
			return nil, err
		}
		address = net.JoinHostPort(ip.String(), port)
		leaf = "DIRECT"
	}
	if devicePolicy(leaf) {
		name := strings.TrimPrefix(leaf, "DEVICE:")
		if c.ManagedDevices[normalizedHost(name)] != nil {
			return c.dialDevice(ctx, name, network, address)
		}
		if proxy := c.Ponte.DeviceBridges[normalizedHost(name)]; proxy != "" {
			return c.dialPonteBridge(ctx, network, address, proxy)
		}
		_, err := c.ponteAddress(strings.TrimPrefix(leaf, "DEVICE:"))
		if err != nil {
			return nil, err
		}
		leaf = "DIRECT"
	}
	switch leaf {
	case "REJECT", "REJECT-DROP", "REJECT-NO-DROP":
		return nil, ErrRejected
	case "REJECT-TINYGIF":
		if network == "udp" {
			return nil, ErrRejected
		}
		return newTinyGifConn(), nil
	case "DIRECT":
		return c.directDial(ctx, network, address)
	}
	p, ok := c.policies[leaf]
	if !ok {
		return nil, fmt.Errorf("unknown outbound %s", leaf)
	}
	dial := c.directDial
	if p.DialerProxy != "" {
		chain, err := c.ResolvePolicy(ctx, p.DialerProxy, p.Server, sel)
		if err != nil {
			return nil, err
		}
		dial = func(ctx context.Context, netw, addr string) (net.Conn, error) {
			return c.DialSelected(ctx, netw, addr, chain[len(chain)-1], sel)
		}
	} else if p.TFO || (p.IPVersion != "" && p.IPVersion != "dual") {
		dial = func(ctx context.Context, netw, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// An explicit SOCKS UDP relay may differ from the configured server.
			if normalizedHost(host) != normalizedHost(p.Server) {
				return c.directDial(ctx, netw, addr)
			}
			if p.TFO && netw == "tcp" {
				ctx = context.WithValue(ctx, fastOpenKey{}, true)
			}
			version := p.IPVersion
			if _, err := netip.ParseAddr(host); err == nil {
				version = ""
			}
			return c.dialIPVersion(ctx, netw, addr, version)
		}
	}
	connectTimeout := p.TestTimeout
	if connectTimeout == 0 {
		connectTimeout = c.TestTimeout
	}
	if connectTimeout > 0 || ctx.Value(probeTimeoutKey{}) != nil {
		endpoint := net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
		configuredTimeout := time.Duration(connectTimeout * float64(time.Second))
		dialCarrier := dial
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != endpoint {
				return dialCarrier(ctx, network, addr)
			}
			// A pooled adapter may reuse this dialer after a probe completes.
			// Read the current attempt's override inside the callback.
			timeout := configuredTimeout
			if probeTimeout, testing := ctx.Value(probeTimeoutKey{}).(time.Duration); testing {
				timeout = probeTimeout
			}
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(context.WithValue(ctx, proxyDialTimeoutKey{}, timeout), timeout)
				defer cancel()
			}
			return dialCarrier(ctx, network, addr)
		}
	}
	if usesXray(p) {
		if p.DialerProxy == "" {
			ctx = context.WithValue(ctx, advancedPoolKey{}, &c.advancedSessions)
		}
		return advancedDial(ctx, network, address, p, dial)
	}
	switch p.Type {
	case "http", "socks5", "trojan", "ss", "vmess", "vless":
	default:
		if p.Type == "snell" && p.Reuse {
			ctx = context.WithValue(ctx, snellPoolKey{}, &c.snellSessions)
		}
		if p.Type == "h2-connect" && p.DialerProxy == "" {
			ctx = context.WithValue(ctx, h2PoolKey{}, &c.h2Sessions)
		}
		if (p.Type == "anytls" || p.Type == "hysteria2" || (p.Type == "tuic" && p.Token == "")) && p.DialerProxy == "" {
			ctx = context.WithValue(ctx, advancedPoolKey{}, &c.advancedSessions)
		}
		return advancedDial(ctx, network, address, p, dial)
	}
	return c.dialProxyTransport(ctx, network, address, p, dial)
}
func (c *CoreConfig) dialProxyTransport(ctx context.Context, network, address string, p PolicyConfig, dial streamDial) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("unsupported network %s", network)
	}
	dst := M.ParseSocksaddr(address)
	if !dst.IsValid() || dst.Port == 0 {
		return nil, errors.New("invalid destination address")
	}
	endpoint := net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
	carrier := "tcp"
	if network == "udp" {
		if p.Type == "http" {
			return nil, fmt.Errorf("%s does not support UDP", p.Name)
		}
		if (p.Type == "ss" || p.Type == "socks5") && !p.UDP {
			return nil, fmt.Errorf("%s: UDP relay is disabled", p.Name)
		}
		if p.Type == "ss" {
			carrier = "udp"
		}
	}
	raw, err := dial(ctx, carrier, endpoint)
	if err != nil {
		return nil, err
	}
	conn := raw
	success := false
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer func() {
		stopCancel()
		if !success {
			_ = raw.Close()
		}
	}()
	deadline := time.Now().Add(12 * time.Second)
	if timeout, ok := ctx.Deadline(); ok && timeout.Before(deadline) {
		deadline = timeout
	}
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if p.TLS || p.Type == "trojan" {
		name := p.SNI
		if name == "" {
			name = p.ServerName
		}
		if name == "" {
			name = p.Server
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name, InsecureSkipVerify: p.SkipCertVerify, NextProtos: p.ALPN}
		if p.Type == "http" || (p.WS && len(cfg.NextProtos) == 0) {
			cfg.NextProtos = []string{"http/1.1"}
		}
		wrapped := tls.Client(conn, cfg)
		if err := wrapped.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = wrapped
	}
	if p.WS && (p.Type == "vmess" || p.Type == "vless" || p.Type == "trojan") {
		conn, err = wsUpgrade(conn, p)
		if err != nil {
			return nil, err
		}
	}
	var result net.Conn
	switch p.Type {
	case "http":
		result, err = httpTunnel(conn, address, p)
	case "socks5":
		result, err = c.socksTunnel(ctx, conn, network, dst, p, dial)
	case "trojan":
		result, err = trojanTunnel(conn, network, dst, p.Password)
	case "vmess":
		result, err = p.dialVMess(conn, network, dst)
	case "vless":
		client := p.vlessClient
		if client == nil {
			client, err = vless.NewClient(p.UUID, p.Flow, logger.NOP())
		}
		if err == nil {
			if network == "udp" {
				result, err = client.DialXUDPPacketConn(conn, dst)
			} else {
				result, err = client.DialConn(conn, dst)
			}
		}
	case "ss":
		method := p.ssMethod
		if method == nil {
			method, err = ssMethod(p)
		}
		if err == nil {
			if network == "udp" {
				result = &ssDatagram{Conn: conn, packets: method.DialPacketConn(conn), dst: dst}
			} else {
				result, err = method.DialConn(conn, dst)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if !stopCancel() && ctx.Err() != nil {
		result.Close()
		return nil, ctx.Err()
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		result.Close()
		return nil, err
	}
	success = true
	// Protocols which frame TCP streams still require a physical half-close.
	if network == "tcp" {
		return &outboundStream{Conn: result, transport: conn}, nil
	}
	return result, nil
}

func interleaveAddresses(ips []netip.Addr) []netip.Addr {
	var v6, v4 []netip.Addr
	for _, ip := range ips {
		if ip.Is6() {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	if len(v6) == 0 || len(v4) == 0 {
		return ips
	}
	out := make([]netip.Addr, 0, len(ips))
	firstV6 := ips[0].Is6()
	for i := 0; i < len(v6) || i < len(v4); i++ {
		if firstV6 {
			if i < len(v6) {
				out = append(out, v6[i])
			}
			if i < len(v4) {
				out = append(out, v4[i])
			}
		} else {
			if i < len(v4) {
				out = append(out, v4[i])
			}
			if i < len(v6) {
				out = append(out, v6[i])
			}
		}
	}
	return out
}

type proxyDialTimeoutKey struct{}
type fastOpenKey struct{}

func carrierDialTimeout(ctx context.Context) time.Duration {
	if timeout, configured := ctx.Value(proxyDialTimeoutKey{}).(time.Duration); configured {
		return timeout
	}
	return 8 * time.Second
}

func (c *CoreConfig) directDial(ctx context.Context, network, address string) (net.Conn, error) {
	return c.dialIPVersion(ctx, network, address, "")
}

func (c *CoreConfig) dialIPVersion(ctx context.Context, network, address, version string) (net.Conn, error) {
	if carrier, ok := ctx.Value(splitCarrierKey{}).(splitCarrier); ok {
		return carrier(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	queryNetwork := "ip"
	switch version {
	case "v4-only":
		queryNetwork = "ip4"
	case "v6-only":
		queryNetwork = "ip6"
	}
	ips, err := c.lookupWithScope(ctx, host, c.resolvers, "default", queryNetwork)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: carrierDialTimeout(ctx), KeepAlive: 30 * time.Second}
	if ctx.Value(fastOpenKey{}) == true && network == "tcp" {
		// A deferred socket cannot win a Happy Eyeballs race: at this point
		// the kernel has not yet sent its SYN. Race ordinary connections if
		// more than one usable address remains, without duplicating SYN data.
		var only netip.Addr
		for _, ip := range ips {
			ip = ip.Unmap()
			if (version == "v4-only" && !ip.Is4()) || (version == "v6-only" && !ip.Is6()) {
				continue
			}
			if only.IsValid() && only != ip {
				only = netip.Addr{}
				break
			}
			only = ip
		}
		if only.IsValid() {
			conn, err := prepareFastOpen(ctx, net.JoinHostPort(only.String(), port), 0)
			if conn != nil || err != nil {
				return conn, err
			}
		}
	}
	return dialResolvedAddresses(ctx, network, port, version, ips, d.DialContext)
}

func dialResolvedAddresses(ctx context.Context, network, port, version string, ips []netip.Addr, dial streamDial) (net.Conn, error) {
	dialIPs := func(ctx context.Context, addresses []netip.Addr) (net.Conn, error) {
		return raceDial(ctx, len(addresses), 250*time.Millisecond, func(ctx context.Context, i int) (net.Conn, error) {
			return dial(ctx, network, net.JoinHostPort(addresses[i].String(), port))
		})
	}
	if version == "" || version == "dual" {
		if len(ips) > 1 {
			ips = interleaveAddresses(ips)
		}
		return dialIPs(ctx, ips)
	}

	// Static host mappings and DNS scripts can return both families even
	// for a single-family query. Keep their cached slices immutable.
	var preferred, fallback []netip.Addr
	wantV6 := version == "v6-only" || version == "prefer-v6"
	for _, ip := range ips {
		if ip.Unmap().Is6() == wantV6 {
			preferred = append(preferred, ip)
		} else {
			fallback = append(fallback, ip)
		}
	}
	if version == "v4-only" || version == "v6-only" || len(fallback) == 0 {
		return dialIPs(ctx, preferred)
	}
	if len(preferred) == 0 {
		return dialIPs(ctx, fallback)
	}
	// Surge gives TCP connections to the preferred family a three-second
	// head start. A definitive failure releases the fallback immediately.
	families := [2][]netip.Addr{preferred, fallback}
	delay := 250 * time.Millisecond
	if network == "tcp" {
		delay = 3 * time.Second
	}
	return raceDial(ctx, len(families), delay, func(ctx context.Context, i int) (net.Conn, error) {
		return dialIPs(ctx, families[i])
	})
}

func raceDial(ctx context.Context, count int, delay time.Duration, dial func(context.Context, int) (net.Conn, error)) (net.Conn, error) {
	if count == 0 {
		return nil, errors.New("no usable address")
	}
	if count == 1 {
		return dial(ctx, 0)
	}
	dialCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	type attempt struct {
		conn net.Conn
		err  error
	}
	results := make(chan attempt, count)
	started := 0
	launch := func(index int) {
		started++
		go func() {
			conn, e := dial(dialCtx, index)
			results <- attempt{conn: conn, err: e}
		}()
	}

	launch(0)
	nextIdx := 1
	timer := time.NewTimer(delay)
	defer timer.Stop()

	completed := 0
	var lastErr error
	drain := func(remaining int) {
		if remaining <= 0 {
			return
		}
		go func() {
			for range remaining {
				if r := <-results; r.conn != nil {
					_ = r.conn.Close()
				}
			}
		}()
	}

	for completed < count {
		var timerCh <-chan time.Time
		if nextIdx < count {
			timerCh = timer.C
		}
		select {
		case <-ctx.Done():
			drain(started - completed)
			return nil, ctx.Err()
		case <-timerCh:
			launch(nextIdx)
			nextIdx++
			if nextIdx < count {
				timer.Reset(delay)
			}
		case res := <-results:
			completed++
			if res.err == nil && res.conn != nil {
				cancelAll()
				drain(started - completed)
				return res.conn, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
			if nextIdx < count && completed == started {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				launch(nextIdx)
				nextIdx++
				if nextIdx < count {
					timer.Reset(delay)
				}
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no usable address")
	}
	return nil, lastErr
}

type outboundStream struct {
	net.Conn
	transport net.Conn
}

func (s *outboundStream) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	if c, ok := s.transport.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}

type bufferedTunnel struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedTunnel) Read(p []byte) (int, error) { return b.r.Read(p) }
func httpTunnel(conn net.Conn, address string, p PolicyConfig) (net.Conn, error) {
	req := http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: make(http.Header)}
	if p.Username != "" || p.Password != "" {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.Username+":"+p.Password)))
	}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, &req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream CONNECT returned %s", resp.Status)
	}
	return &bufferedTunnel{Conn: conn, r: r}, nil
}

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func computeWSAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func wsUpgrade(conn net.Conn, p PolicyConfig) (net.Conn, error) {
	wsPath := p.WSPath
	if wsPath == "" {
		wsPath = "/"
	} else if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	hostHeader := ""
	for k, v := range p.WSHeaders {
		if strings.EqualFold(k, "Host") {
			hostHeader = v
			break
		}
	}
	if hostHeader == "" {
		if p.SNI != "" {
			hostHeader = p.SNI
		} else if p.ServerName != "" {
			hostHeader = p.ServerName
		} else {
			hostHeader = p.Server
		}
	}
	var rawKey [16]byte
	if _, err := rand.Read(rawKey[:]); err != nil {
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(rawKey[:])

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", wsPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", hostHeader)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", secKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	if len(p.WSHeaders) > 0 {
		keys := make([]string, 0, len(p.WSHeaders))
		for k := range p.WSHeaders {
			if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Upgrade") || strings.EqualFold(k, "Connection") ||
				strings.EqualFold(k, "Sec-WebSocket-Key") || strings.EqualFold(k, "Sec-WebSocket-Version") {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, p.WSHeaders[k])
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("websocket upgrade failed: %s", resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		resp.Header.Get("Sec-WebSocket-Accept") != computeWSAccept(secKey) {
		return nil, errors.New("invalid websocket upgrade response")
	}
	return &wsConn{Conn: conn, r: br}, nil
}

type wsConn struct {
	net.Conn
	r         *bufio.Reader
	readMu    sync.Mutex
	writeMu   sync.Mutex
	remaining int64
	masked    bool
	maskKey   [4]byte
	maskPos   int
	closed    atomic.Bool
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() {
		return net.ErrClosed
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	var hdr [14]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	hdrLen := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	copy(hdr[hdrLen:hdrLen+4], mask[:])
	hdrLen += 4

	total := hdrLen + n
	var buf []byte
	var pooled *datagramBuf
	if total <= len(datagramBuf{}) {
		pooled = datagramPool.Get().(*datagramBuf)
		buf = pooled[:total]
	} else {
		buf = make([]byte, total)
	}
	copy(buf[:hdrLen], hdr[:hdrLen])
	for i, b := range payload {
		buf[hdrLen+i] = b ^ mask[i&3]
	}
	_, err := w.Conn.Write(buf)
	if pooled != nil {
		datagramPool.Put(pooled)
	}
	return err
}

func (w *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.writeFrame(0x02, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	w.readMu.Lock()
	defer w.readMu.Unlock()
	for w.remaining == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(w.r, hdr[:]); err != nil {
			return 0, err
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		length := int64(hdr[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.r, ext[:]); err != nil {
				return 0, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.r, ext[:]); err != nil {
				return 0, err
			}
			u := binary.BigEndian.Uint64(ext[:])
			if u > 1<<62 {
				return 0, errors.New("websocket frame too large")
			}
			length = int64(u)
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, maskKey[:]); err != nil {
				return 0, err
			}
		}
		if opcode >= 0x08 {
			if length > 125 {
				return 0, errors.New("invalid websocket control frame length")
			}
			ctrl := make([]byte, length)
			if length > 0 {
				if _, err := io.ReadFull(w.r, ctrl); err != nil {
					return 0, err
				}
				if masked {
					for i := range ctrl {
						ctrl[i] ^= maskKey[i&3]
					}
				}
			}
			switch opcode {
			case 0x08:
				_ = w.writeFrame(0x08, nil)
				return 0, io.EOF
			case 0x09:
				if err := w.writeFrame(0x0a, ctrl); err != nil {
					return 0, err
				}
			}
			continue
		}
		w.remaining = length
		w.masked = masked
		w.maskKey = maskKey
		w.maskPos = 0
	}

	toRead := len(b)
	if int64(toRead) > w.remaining {
		toRead = int(w.remaining)
	}
	n, err := w.r.Read(b[:toRead])
	if n > 0 {
		if w.masked {
			for i := range n {
				b[i] ^= w.maskKey[(w.maskPos+i)&3]
			}
			w.maskPos = (w.maskPos + n) & 3
		}
		w.remaining -= int64(n)
	}
	return n, err
}

func (w *wsConn) Close() error {
	if w.closed.CompareAndSwap(false, true) {
		return w.Conn.Close()
	}
	return nil
}

func wireAddress(dst M.Socksaddr) ([]byte, error) {
	var wire []byte
	switch {
	case dst.IsIPv4():
		wire = append([]byte{1}, dst.Addr.AsSlice()...)
	case dst.IsIPv6():
		wire = append([]byte{4}, dst.Addr.AsSlice()...)
	default:
		if len(dst.Fqdn) == 0 || len(dst.Fqdn) > 255 {
			return nil, errors.New("invalid destination hostname")
		}
		wire = append([]byte{3, byte(len(dst.Fqdn))}, dst.Fqdn...)
	}
	return binary.BigEndian.AppendUint16(wire, dst.Port), nil
}
func wireReadAddress(r io.Reader) (M.Socksaddr, error) {
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return M.Socksaddr{}, err
	}
	var n int
	var domain bool
	switch t[0] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		domain = true
		if _, err := io.ReadFull(r, t[:]); err != nil {
			return M.Socksaddr{}, err
		}
		n = int(t[0])
		if n == 0 {
			return M.Socksaddr{}, errors.New("empty SOCKS hostname")
		}
	default:
		return M.Socksaddr{}, errors.New("invalid SOCKS address type")
	}
	v := make([]byte, n+2)
	if _, err := io.ReadFull(r, v); err != nil {
		return M.Socksaddr{}, err
	}
	dst := M.Socksaddr{Port: binary.BigEndian.Uint16(v[n:])}
	if domain {
		dst.Fqdn = string(v[:n])
	} else {
		dst.Addr, _ = netip.AddrFromSlice(v[:n])
	}
	return dst, nil
}
func (c *CoreConfig) socksTunnel(ctx context.Context, conn net.Conn, network string, dst M.Socksaddr, p PolicyConfig, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	method := byte(0)
	if p.Username != "" || p.Password != "" {
		method = 2
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	if reply[0] != 5 || reply[1] != method {
		return nil, errors.New("SOCKS5 authentication method rejected")
	}
	if method == 2 {
		auth := append([]byte{1, byte(len(p.Username))}, p.Username...)
		auth = append(auth, byte(len(p.Password)))
		auth = append(auth, p.Password...)
		if _, err := conn.Write(auth); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return nil, err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return nil, errors.New("SOCKS5 authentication failed")
		}
	}
	target := dst
	command := byte(1)
	if network == "udp" {
		command = 3
		target = M.ParseSocksaddr("0.0.0.0:0")
	}
	wire, err := wireAddress(target)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append([]byte{5, command, 0}, wire...)); err != nil {
		return nil, err
	}
	var head [3]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	if head[0] != 5 || head[1] != 0 || head[2] != 0 {
		return nil, fmt.Errorf("SOCKS5 command rejected (%d)", head[1])
	}
	relay, err := wireReadAddress(conn)
	if err != nil {
		return nil, err
	}
	if network == "tcp" {
		return conn, nil
	}
	if relay.Addr.IsUnspecified() {
		relay = M.ParseSocksaddrHostPort(p.Server, relay.Port)
	}
	if relay.Port == 0 {
		return nil, errors.New("invalid SOCKS5 UDP relay port")
	}
	data, err := dial(ctx, "udp", relay.String())
	if err != nil {
		return nil, err
	}
	dstWire, err := wireAddress(dst)
	if err != nil {
		data.Close()
		return nil, err
	}
	go func() { _, _ = io.Copy(io.Discard, conn); _ = data.Close() }()
	return &socksDatagram{Conn: data, control: conn, dst: dstWire}, nil
}

type socksDatagram struct {
	net.Conn
	control net.Conn
	dst     []byte
}

func (s *socksDatagram) Close() error { _ = s.control.Close(); return s.Conn.Close() }
func (s *socksDatagram) Write(p []byte) (int, error) {
	total := 3 + len(s.dst) + len(p)
	var wire []byte
	var pooled *datagramBuf
	if total <= len(datagramBuf{}) {
		pooled = datagramPool.Get().(*datagramBuf)
		wire = pooled[:0]
	} else {
		wire = make([]byte, 0, total)
	}
	wire = append(wire, 0, 0, 0)
	wire = append(wire, s.dst...)
	wire = append(wire, p...)
	_, err := s.Conn.Write(wire)
	if pooled != nil {
		datagramPool.Put(pooled)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
func (s *socksDatagram) Read(p []byte) (int, error) {
	pooled := datagramPool.Get().(*datagramBuf)
	defer datagramPool.Put(pooled)
	buf := pooled[:]
	for {
		n, err := s.Conn.Read(buf)
		if err != nil {
			return 0, err
		}
		if n < 4 || !bytes.Equal(buf[:3], []byte{0, 0, 0}) {
			continue
		}
		r := bytes.NewReader(buf[3:n])
		if _, err := wireReadAddress(r); err != nil {
			continue
		}
		return copy(p, buf[n-r.Len():n]), nil
	}
}

type ssDatagram struct {
	net.Conn
	packets net.PacketConn
	dst     M.Socksaddr
}

func (s *ssDatagram) Read(p []byte) (int, error)  { n, _, err := s.packets.ReadFrom(p); return n, err }
func (s *ssDatagram) Write(p []byte) (int, error) { return s.packets.WriteTo(p, s.dst) }

func trojanTunnel(conn net.Conn, network string, dst M.Socksaddr, password string) (net.Conn, error) {
	hash := sha256.New224()
	_, _ = hash.Write([]byte(password))
	request := append([]byte(hex.EncodeToString(hash.Sum(nil))), '\r', '\n')
	cmd := byte(1)
	if network == "udp" {
		cmd = 3
	}
	request = append(request, cmd)
	wire, err := wireAddress(dst)
	if err != nil {
		return nil, err
	}
	request = append(request, wire...)
	request = append(request, '\r', '\n')
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	if network == "udp" {
		return &trojanDatagram{Conn: conn, dst: wire}, nil
	}
	return conn, nil
}

type trojanDatagram struct {
	net.Conn
	dst []byte
}

func (t *trojanDatagram) Write(p []byte) (int, error) {
	if len(p) > 65535 {
		return 0, errors.New("datagram too large")
	}
	total := len(t.dst) + 4 + len(p)
	var frame []byte
	var pooled *datagramBuf
	if total <= len(datagramBuf{}) {
		pooled = datagramPool.Get().(*datagramBuf)
		frame = pooled[:0]
	} else {
		frame = make([]byte, 0, total)
	}
	frame = append(frame, t.dst...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(p)))
	frame = append(frame, '\r', '\n')
	frame = append(frame, p...)
	_, err := t.Conn.Write(frame)
	if pooled != nil {
		datagramPool.Put(pooled)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
func (t *trojanDatagram) Read(p []byte) (int, error) {
	if _, err := wireReadAddress(t.Conn); err != nil {
		return 0, err
	}
	var h [4]byte
	if _, err := io.ReadFull(t.Conn, h[:]); err != nil {
		return 0, err
	}
	if string(h[2:]) != "\r\n" {
		return 0, errors.New("invalid Trojan UDP frame")
	}
	ipLen := int(binary.BigEndian.Uint16(h[:2]))
	n, err := io.ReadFull(t.Conn, p[:min(len(p), ipLen)])
	if err != nil {
		return n, err
	}
	if n < ipLen {
		_, err = io.CopyN(io.Discard, t.Conn, int64(ipLen-n))
	}
	return n, err
}
