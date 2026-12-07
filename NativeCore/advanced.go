package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/tuic"
	packetio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	singtls "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/common/uot"
)

// These adapters own individual wire protocol sessions. Routing, configuration,
// inbound handling and connection accounting are provided by the native core.
type streamDial = func(context.Context, string, string) (net.Conn, error)
type wireDialer struct{ dial streamDial }

func (d wireDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	return d.dial(ctx, network, dest.String())
}
func (d wireDialer) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	c, err := d.DialContext(ctx, "udp", dest)
	if err != nil {
		return nil, err
	}
	return packetio.NewUnbindPacketConn(c), nil
}

type wireTLS struct{ cfg *tls.Config }

func (t wireTLS) ServerName() string                      { return t.cfg.ServerName }
func (t wireTLS) SetServerName(s string)                  { t.cfg.ServerName = s }
func (t wireTLS) NextProtos() []string                    { return t.cfg.NextProtos }
func (t wireTLS) SetNextProtos(a []string)                { t.cfg.NextProtos = a }
func (t wireTLS) Config() (*tls.Config, error)            { return t.cfg, nil }
func (t wireTLS) Client(c net.Conn) (singtls.Conn, error) { return tls.Client(c, t.cfg), nil }
func (t wireTLS) Clone() singtls.Config                   { return wireTLS{t.cfg.Clone()} }

func bandwidth(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(s, "Mbps")), 10, 36)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid bandwidth %q", s)
	}
	return n * 125000, nil
}

// Convert Surge's semicolon-delimited list to sing-quic's inclusive ranges.
// Merge overlaps before passing them on: the library expands every range into
// individual port numbers, and a destination should appear only once.
func hysteriaPortRanges(spec string) ([]string, error) {
	if spec == "" {
		return nil, nil
	}
	type interval struct{ first, last int }
	var spans []interval
	for field := range strings.SplitSeq(spec, ";") {
		field = strings.TrimSpace(field)
		start, end, found := strings.Cut(field, "-")
		if !found {
			end = start
		}
		first, err1 := strconv.ParseUint(strings.TrimSpace(start), 10, 16)
		last, err2 := strconv.ParseUint(strings.TrimSpace(end), 10, 16)
		if err1 != nil || err2 != nil || first == 0 || last < first {
			return nil, fmt.Errorf("invalid Hysteria 2 port-hopping range %q", field)
		}
		spans = append(spans, interval{int(first), int(last)})
	}
	slices.SortFunc(spans, func(a, b interval) int { return a.first - b.first })
	var ranges []string
	current := spans[0]
	for _, next := range spans[1:] {
		if next.first <= current.last+1 {
			current.last = max(current.last, next.last)
		} else {
			ranges = append(ranges, fmt.Sprintf("%d:%d", current.first, current.last))
			current = next
		}
	}
	return append(ranges, fmt.Sprintf("%d:%d", current.first, current.last)), nil
}

func hysteriaHoppingOptions(p PolicyConfig) ([]string, time.Duration, error) {
	if p.PortHoppingInterval < 0 || int64(p.PortHoppingInterval) > math.MaxInt64/int64(time.Second) {
		return nil, 0, errors.New("invalid Hysteria 2 port-hopping-interval")
	}
	if p.PortHopping != "" && p.DialerProxy != "" {
		return nil, 0, errors.New("Hysteria 2 port-hopping cannot be combined with an underlying proxy")
	}
	ranges, err := hysteriaPortRanges(p.PortHopping)
	return ranges, time.Duration(p.PortHoppingInterval) * time.Second, err
}

func advancedValidate(p PolicyConfig) error {
	switch p.Type {
	case "h2-connect":
		return h2Validate(p)
	case "ssh":
		_, err := sshOptions(p)
		return err
	case "snell":
		return legacyValidate(p)
	case "tuic":
		if p.Token != "" {
			return legacyValidate(p)
		}
		if _, err := uuid.FromString(p.UUID); err != nil {
			return errors.New("TUIC v5 requires a UUID")
		}
	case "hysteria2":
		if _, _, err := hysteriaHoppingOptions(p); err != nil {
			return err
		}
		if _, err := bandwidth(p.Up); err != nil {
			return err
		}
		if _, err := bandwidth(p.Down); err != nil {
			return err
		}
	case "anytls":
	default:
		return fmt.Errorf("unsupported proxy protocol %q", p.Type)
	}
	if p.Password == "" {
		return fmt.Errorf("%s requires a password", p.Type)
	}
	return nil
}

type quicPeer interface {
	DialConn(context.Context, M.Socksaddr) (net.Conn, error)
	ListenPacket(context.Context) (net.PacketConn, error)
	CloseWithError(error) error
}
type sessionStream struct {
	net.Conn
	release func()
	once    sync.Once
}

func (s *sessionStream) Close() error {
	var err error
	s.once.Do(func() { err = s.Conn.Close(); s.release() })
	return err
}
func (s *sessionStream) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	// Some multiplexed streams have no independent send-side shutdown.
	return nil
}

type advancedPoolKey struct{}

type advancedPool struct {
	mu       sync.Mutex
	reaping  sync.WaitGroup
	retired  bool
	entries  map[string]*advancedEntry
	starting map[string]chan struct{}
}

type advancedEntry struct {
	xray     *xrayWorker
	name     string
	any      *anytls.Client
	quic     quicPeer
	quicOpen chan struct{}
	cancel   context.CancelFunc
	streams  int
	idle     *time.Timer
	lastIdle time.Time
	dead     bool
}

func (e *advancedEntry) stopIdleTimer() {
	if e.idle != nil {
		e.idle.Stop()
		e.idle = nil
	}
}

func (e *advancedEntry) close() {
	e.cancel()
	if e.xray != nil {
		<-e.xray.done
	}
	if e.any != nil {
		_ = e.any.Close()
	}
	if e.quic != nil {
		_ = e.quic.CloseWithError(net.ErrClosed)
	}
}

func (pool *advancedPool) acquire(ctx context.Context, p PolicyConfig, dial streamDial) (*advancedEntry, error) {
	for {
		pool.mu.Lock()
		if pool.retired {
			pool.mu.Unlock()
			return nil, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			pool.mu.Unlock()
			return nil, err
		}
		if entry := pool.entries[p.Name]; entry != nil && !entry.dead {
			entry.stopIdleTimer()
			entry.streams++
			pool.mu.Unlock()
			return entry, nil
		}
		if started := pool.starting[p.Name]; started != nil {
			pool.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-started:
				continue
			}
		}
		if pool.starting == nil {
			pool.starting = make(map[string]chan struct{})
		}
		started := make(chan struct{})
		pool.starting[p.Name] = started
		pool.mu.Unlock()

		lifetime, cancel := context.WithCancel(context.Background())
		abort := context.AfterFunc(ctx, cancel)
		entry, err := newAdvancedEntry(lifetime, cancel, p, dial)
		abort()
		if cancelled := ctx.Err(); cancelled != nil {
			err = cancelled
		}
		pool.mu.Lock()
		delete(pool.starting, p.Name)
		close(started)
		if pool.retired && err == nil {
			err = net.ErrClosed
		}
		if err != nil {
			pool.mu.Unlock()
			cancel()
			if entry != nil {
				entry.close()
			}
			return nil, err
		}
		if pool.entries == nil {
			pool.entries = make(map[string]*advancedEntry)
		}
		entry.streams = 1
		if entry.quic != nil {
			entry.quicOpen = make(chan struct{}, 1)
		}
		pool.entries[p.Name] = entry
		pool.mu.Unlock()
		return entry, nil
	}
}

func (pool *advancedPool) invalidate(entry *advancedEntry) {
	pool.mu.Lock()
	entry.dead = true
	if pool.entries[entry.name] == entry {
		delete(pool.entries, entry.name)
	}
	pool.mu.Unlock()
}

func (pool *advancedPool) release(entry *advancedEntry) {
	pool.mu.Lock()
	discard := pool.releaseLocked(entry)
	// Retirement waits for cleanups it inherited. Streams still active at
	// retirement finish independently when their owners close them.
	waitAtRetirement := discard != nil && !pool.retired
	if waitAtRetirement {
		pool.reaping.Add(1)
	}
	pool.mu.Unlock()
	if discard != nil {
		discard.close()
		if waitAtRetirement {
			pool.reaping.Done()
		}
	}
}

func (pool *advancedPool) releaseLocked(entry *advancedEntry) *advancedEntry {
	entry.streams--
	if entry.streams > 0 {
		return nil
	}
	if pool.retired || entry.dead || pool.entries[entry.name] != entry {
		if pool.entries[entry.name] == entry {
			delete(pool.entries, entry.name)
		}
		return entry
	}
	var discard *advancedEntry
	if entry.xray != nil {
		// A latency check may visit hundreds of nodes. Only a few idle helper
		// processes should survive a completed check. Active streams always drain.
		const maxIdleXray = 4
		entry.lastIdle = time.Now()
		var oldest *advancedEntry
		count := 0
		for _, peer := range pool.entries {
			if peer.xray != nil && peer.streams == 0 {
				count++
				if oldest == nil || peer.lastIdle.Before(oldest.lastIdle) {
					oldest = peer
				}
			}
		}
		if count > maxIdleXray {
			delete(pool.entries, oldest.name)
			oldest.stopIdleTimer()
			discard = oldest
			if oldest == entry {
				return discard
			}
		}
	}
	var timer *time.Timer
	timer = time.AfterFunc(60*time.Second, func() {
		pool.mu.Lock()
		if entry.idle != timer || entry.streams != 0 || pool.entries[entry.name] != entry {
			pool.mu.Unlock()
			return
		}
		entry.idle = nil
		delete(pool.entries, entry.name)
		pool.reaping.Add(1)
		pool.mu.Unlock()
		entry.close()
		pool.reaping.Done()
	})
	entry.idle = timer
	return discard
}

func (pool *advancedPool) retire() {
	pool.mu.Lock()
	if pool.retired {
		pool.mu.Unlock()
		pool.reaping.Wait()
		return
	}
	pool.retired = true
	var idle []*advancedEntry
	for name, entry := range pool.entries {
		entry.stopIdleTimer()
		if entry.streams == 0 {
			delete(pool.entries, name)
			idle = append(idle, entry)
		} else {
			entry.dead = true
		}
	}
	pool.reaping.Add(len(idle))
	pool.mu.Unlock()
	for _, entry := range idle {
		entry.close()
		pool.reaping.Done()
	}
	pool.reaping.Wait()
}

func newAdvancedEntry(lifetime context.Context, cancel context.CancelFunc, p PolicyConfig, dial streamDial) (*advancedEntry, error) {
	server := M.ParseSocksaddr(net.JoinHostPort(p.Server, strconv.Itoa(p.Port)))
	sni := p.SNI
	if sni == "" {
		sni = p.ServerName
	}
	if sni == "" {
		sni = p.Server
	}
	security := wireTLS{&tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, InsecureSkipVerify: p.SkipCertVerify, NextProtos: p.ALPN}}
	entry := &advancedEntry{name: p.Name, cancel: cancel}
	if usesXray(p) {
		worker, err := startXrayWorker(lifetime, p, dial)
		if err != nil {
			cancel()
			return nil, err
		}
		entry.xray = worker
		return entry, nil
	}
	switch p.Type {
	case "anytls":
		client, err := anytls.NewClient(lifetime, anytls.ClientConfig{
			Password:     p.Password,
			DisableReuse: false,
			Logger:       logger.NOP(),
			DialOut: func(dialCtx context.Context) (net.Conn, error) {
				raw, e := dial(dialCtx, "tcp", server.String())
				if e != nil {
					return nil, e
				}
				secure := tls.Client(raw, security.cfg)
				if e = secure.HandshakeContext(dialCtx); e != nil {
					_ = raw.Close()
					return nil, e
				}
				return secure, nil
			},
		})
		if err != nil {
			cancel()
			return nil, err
		}
		entry.any = client
		return entry, nil
	case "hysteria2":
		ports, interval, err := hysteriaHoppingOptions(p)
		if err != nil {
			cancel()
			return nil, err
		}
		up, _ := bandwidth(p.Up)
		down, _ := bandwidth(p.Down)
		peer, err := hysteria2.NewClient(hysteria2.ClientOptions{
			Context:       lifetime,
			Dialer:        wireDialer{dial},
			Logger:        logger.NOP(),
			ServerAddress: server,
			ServerPorts:   ports,
			HopInterval:   interval,
			TLSConfig:     security,
			Password:      p.Password,
			SendBPS:       up,
			ReceiveBPS:    down,
		})
		if err != nil {
			cancel()
			return nil, err
		}
		entry.quic = peer
		return entry, nil
	case "tuic":
		id, err := uuid.FromString(p.UUID)
		if err != nil {
			cancel()
			return nil, err
		}
		if len(security.cfg.NextProtos) == 0 {
			security.cfg.NextProtos = []string{"h3"}
		}
		peer, err := tuic.NewClient(tuic.ClientOptions{
			Context:       lifetime,
			Dialer:        wireDialer{dial},
			ServerAddress: server,
			TLSConfig:     security,
			UUID:          id,
			Password:      p.Password,
		})
		if err != nil {
			cancel()
			return nil, err
		}
		entry.quic = peer
		return entry, nil
	default:
		cancel()
		return nil, errors.New("unsupported outbound protocol")
	}
}

func openAdvancedStream(ctx context.Context, entry *advancedEntry, network string, destination M.Socksaddr) (net.Conn, error) {
	if entry.xray != nil {
		return entry.xray.open(ctx, network, destination)
	}
	if entry.any != nil {
		if network == "udp" {
			stream, err := entry.any.CreateProxy(ctx, uot.RequestDestination(uot.Version))
			if err != nil {
				return nil, err
			}
			conn, err := (&uot.Client{Version: uot.Version}).DialEarlyConn(stream, true, destination)
			if err != nil {
				_ = stream.Close()
				return nil, err
			}
			return conn, nil
		}
		return entry.any.CreateProxy(ctx, destination)
	}
	if network == "udp" {
		packet, err := entry.quic.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return packetio.NewBindPacketConn(packet, destination), nil
	}
	return entry.quic.DialConn(ctx, destination)
}

// The QUIC adapters use the peer lifetime to establish their carrier. A
// cancelled caller can leave immediately while at most one open continues
// per peer. The unbuffered result transfers the caller's lease to the caller
// on delivery; otherwise the opening goroutine closes the stream and releases
// that lease. Established streams never use the gate for their I/O.
func (pool *advancedPool) openQUIC(ctx context.Context, entry *advancedEntry, network string, destination M.Socksaddr) (net.Conn, error) {
	select {
	case <-ctx.Done():
		pool.release(entry)
		return nil, ctx.Err()
	case entry.quicOpen <- struct{}{}:
	}
	if err := ctx.Err(); err != nil {
		<-entry.quicOpen
		pool.release(entry)
		return nil, err
	}
	type result struct {
		conn net.Conn
		err  error
	}
	ready := make(chan result)
	go func() {
		defer func() { <-entry.quicOpen }()
		conn, err := openAdvancedStream(ctx, entry, network, destination)
		select {
		case ready <- result{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
			pool.release(entry)
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case got := <-ready:
		return pool.finishOpen(ctx, entry, got.conn, got.err)
	}
}

func (pool *advancedPool) finishOpen(ctx context.Context, entry *advancedEntry, conn net.Conn, err error) (net.Conn, error) {
	if cancelled := ctx.Err(); cancelled != nil {
		if conn != nil {
			_ = conn.Close()
		}
		pool.release(entry)
		return nil, cancelled
	}
	if err != nil {
		pool.invalidate(entry)
		pool.release(entry)
		return nil, err
	}
	return &sessionStream{Conn: conn, release: func() { pool.release(entry) }}, nil
}

func advancedDial(ctx context.Context, network, address string, p PolicyConfig, dial streamDial) (net.Conn, error) {
	if p.Type == "h2-connect" {
		return dialH2(ctx, network, address, p, dial)
	}
	if p.Type == "ssh" {
		return dialSSH(ctx, network, address, p, dial)
	}
	if p.Type == "snell" || p.Type == "tuic" && p.Token != "" {
		return legacyDial(ctx, network, address, p, dial)
	}
	destination := M.ParseSocksaddr(address)
	if pool, ok := ctx.Value(advancedPoolKey{}).(*advancedPool); ok && pool != nil && p.Name != "" {
		for attempt := range 2 {
			entry, err := pool.acquire(ctx, p, dial)
			if err != nil {
				return nil, err
			}
			var conn net.Conn
			if entry.quic != nil {
				conn, err = pool.openQUIC(ctx, entry, network, destination)
			} else {
				conn, err = openAdvancedStream(ctx, entry, network, destination)
				conn, err = pool.finishOpen(ctx, entry, conn, err)
			}
			if err == nil || attempt == 1 || ctx.Err() != nil {
				return conn, err
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	abortHandshake := context.AfterFunc(ctx, cancel)
	entry, err := newAdvancedEntry(lifetime, cancel, p, dial)
	if err != nil {
		abortHandshake()
		return nil, err
	}
	conn, err := openAdvancedStream(ctx, entry, network, destination)
	abortHandshake()
	if cancelled := ctx.Err(); cancelled != nil {
		err = cancelled
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		entry.close()
		return nil, err
	}
	return &sessionStream{Conn: conn, release: entry.close}, nil
}
