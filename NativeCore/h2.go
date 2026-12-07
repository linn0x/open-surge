package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

type h2PoolKey struct{}
type h2Pool struct {
	mu      sync.Mutex
	entries map[*h2Peer]bool
	retired bool
}
type h2Peer struct {
	cc      *http2.ClientConn
	socket  net.Conn
	name    string
	streams int
	idle    *h2Idle
}

type h2Idle struct{ timer *time.Timer }

func h2Validate(p PolicyConfig) error {
	if p.MaxStreams < 0 {
		return errors.New("max-streams must be positive")
	}
	if len(p.ALPN) > 0 && !slices.Contains(p.ALPN, "h2") {
		return errors.New("h2-connect requires h2 ALPN")
	}
	return nil
}

func (pool *h2Pool) acquire(ctx context.Context, p PolicyConfig, endpoint string, dial streamDial) (*h2Peer, error) {
	limit := p.MaxStreams
	if limit == 0 {
		limit = 32
	}
	pool.mu.Lock()
	if pool.retired {
		pool.mu.Unlock()
		return nil, net.ErrClosed
	}
	for peer := range pool.entries {
		if peer.name == p.Name && peer.streams < limit && peer.cc.ReserveNewRequest() {
			if peer.idle != nil {
				peer.idle.timer.Stop()
				peer.idle = nil
			}
			peer.streams++
			pool.mu.Unlock()
			return peer, nil
		}
	}
	pool.mu.Unlock()
	raw, err := dial(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	sni := p.SNI
	if sni == "" {
		sni = p.Server
	}
	secure := tls.Client(raw, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}, InsecureSkipVerify: p.SkipCertVerify})
	if err = secure.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if secure.ConnectionState().NegotiatedProtocol != "h2" {
		raw.Close()
		return nil, errors.New("proxy did not negotiate HTTP/2")
	}
	tr := &http2.Transport{AllowHTTP: false}
	cc, err := tr.NewClientConn(secure)
	if err != nil {
		secure.Close()
		return nil, err
	}
	if !cc.ReserveNewRequest() {
		cc.Close()
		return nil, errors.New("proxy refused HTTP/2 stream")
	}
	peer := &h2Peer{cc: cc, socket: secure, name: p.Name, streams: 1}
	pool.mu.Lock()
	if pool.retired {
		pool.mu.Unlock()
		cc.Close()
		return nil, net.ErrClosed
	}
	if pool.entries == nil {
		pool.entries = make(map[*h2Peer]bool)
	}
	pool.entries[peer] = true
	pool.mu.Unlock()
	return peer, nil
}

func (pool *h2Pool) release(peer *h2Peer, reuse bool) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	peer.streams--
	if peer.streams != 0 {
		return
	}
	if pool.retired || !reuse || !peer.cc.CanTakeNewRequest() {
		delete(pool.entries, peer)
		peer.cc.Close()
		return
	}
	// Stop may race a timer callback that has already started waiting for mu.
	// Only the timer installed for the current idle interval can expire it.
	idle := new(h2Idle)
	idle.timer = time.AfterFunc(30*time.Second, func() { pool.expire(peer, idle) })
	peer.idle = idle
}

func (pool *h2Pool) expire(peer *h2Peer, timer *h2Idle) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.entries[peer] && peer.streams == 0 && peer.idle == timer {
		peer.idle = nil
		delete(pool.entries, peer)
		peer.cc.Close()
	}
}

// Discard idle peers immediately. In-flight streams keep their connection
// until their last user releases it.
func (pool *h2Pool) retire() {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.retired = true
	for peer := range pool.entries {
		if peer.streams == 0 {
			if peer.idle != nil {
				peer.idle.timer.Stop()
			}
			delete(pool.entries, peer)
			peer.cc.Close()
		}
	}
}

func dialH2(ctx context.Context, network, address string, p PolicyConfig, dial streamDial) (net.Conn, error) {
	if err := h2Validate(p); err != nil {
		return nil, err
	}
	if network != "tcp" && !(network == "udp" && p.UDP) {
		return nil, fmt.Errorf("h2-connect does not enable %s", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || host == "" {
		return nil, errors.New("invalid h2-connect destination")
	}
	ctx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	endpoint := net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
	pool, reuse := ctx.Value(h2PoolKey{}).(*h2Pool)
	if pool == nil {
		pool = &h2Pool{}
	}
	peer, err := pool.acquire(ctx, p, endpoint, dial)
	if err != nil {
		return nil, err
	}

	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	abort := context.AfterFunc(ctx, cancel)
	up, body := net.Pipe()
	req := (&http.Request{Method: "CONNECT", Host: address, URL: &url.URL{Scheme: "https", Host: address}, Header: make(http.Header), Body: body, ContentLength: -1}).WithContext(lifetime)
	if p.Username != "" || p.Password != "" {
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.Username+":"+p.Password)))
	}
	if network == "udp" {
		req.Host = endpoint
		req.URL.Host = endpoint
		req.URL.Path = "/.well-known/masque/udp/" + host + "/" + port + "/"
		req.URL.RawPath = "/.well-known/masque/udp/" + url.QueryEscape(host) + "/" + port + "/"
		req.Header[":protocol"] = []string{"connect-udp"}
		req.Header.Set("Capsule-Protocol", "?1")
	}
	resp, err := peer.cc.RoundTrip(req)
	if !abort() && err == nil {
		err = ctx.Err()
	}
	if err == nil && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		err = fmt.Errorf("HTTP/2 proxy returned %s", resp.Status)
	}
	if err == nil && network == "udp" && resp.Header.Get("Capsule-Protocol") != "?1" {
		err = errors.New("proxy did not negotiate Capsule-Protocol")
	}
	if err != nil {
		cancel()
		up.Close()
		body.Close()
		if resp != nil {
			resp.Body.Close()
		}
		pool.release(peer, reuse)
		return nil, err
	}
	down, download := net.Pipe()
	stream := &h2Tunnel{up: up, down: down, socket: peer.socket, release: func() { cancel(); resp.Body.Close(); pool.release(peer, reuse) }}
	go func() { defer download.Close(); io.Copy(download, resp.Body) }()
	if network == "udp" {
		return &h2Datagrams{h2Tunnel: stream, reader: bufio.NewReader(stream)}, nil
	}
	return stream, nil
}

type h2Tunnel struct {
	up, down, socket net.Conn
	release          func()
	once             sync.Once
}

func (h *h2Tunnel) Read(b []byte) (int, error)  { return h.down.Read(b) }
func (h *h2Tunnel) Write(b []byte) (int, error) { return h.up.Write(b) }
func (h *h2Tunnel) CloseWrite() error           { return h.up.Close() }
func (h *h2Tunnel) Close() error {
	h.once.Do(func() { h.up.Close(); h.down.Close(); h.release() })
	return nil
}
func (h *h2Tunnel) LocalAddr() net.Addr                { return h.socket.LocalAddr() }
func (h *h2Tunnel) RemoteAddr() net.Addr               { return h.socket.RemoteAddr() }
func (h *h2Tunnel) SetReadDeadline(t time.Time) error  { return h.down.SetReadDeadline(t) }
func (h *h2Tunnel) SetWriteDeadline(t time.Time) error { return h.up.SetWriteDeadline(t) }
func (h *h2Tunnel) SetDeadline(t time.Time) error      { h.SetReadDeadline(t); return h.SetWriteDeadline(t) }

type h2Datagrams struct {
	*h2Tunnel
	reader          *bufio.Reader
	readMu, writeMu sync.Mutex
}

func (h *h2Datagrams) Read(b []byte) (int, error) {
	h.readMu.Lock()
	defer h.readMu.Unlock()
	for {
		kind, err := quicvarint.Read(h.reader)
		if err != nil {
			return 0, err
		}
		size, err := quicvarint.Read(h.reader)
		if err != nil {
			return 0, err
		}
		if kind != 0 || size > 65535+8 {
			if _, err := io.CopyN(io.Discard, h.reader, int64(size)); err != nil {
				return 0, err
			}
			continue
		}
		capsule := make([]byte, size)
		if _, err := io.ReadFull(h.reader, capsule); err != nil {
			return 0, err
		}
		id, n, err := quicvarint.Parse(capsule)
		if err != nil {
			return 0, err
		}
		if id == 0 {
			return copy(b, capsule[n:]), nil
		}
	}
}
func (h *h2Datagrams) Write(b []byte) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("oversized h2-connect datagram")
	}
	capsule := quicvarint.Append([]byte{0}, uint64(len(b)+1))
	capsule = append(capsule, 0)
	capsule = append(capsule, b...)
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if _, err := h.h2Tunnel.Write(capsule); err != nil {
		h.Close()
		return 0, err
	}
	return len(b), nil
}
