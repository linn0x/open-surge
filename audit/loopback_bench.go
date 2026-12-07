// Run with `go run audit/loopback_bench.go -core /absolute/path/to/open-surge-core`.
// This standalone standard-library program needs no go.mod or system proxy changes.
// Use -open-only -direct-baseline -core OLD -compare-core NEW to measure
// direct/old/new in all six orders. -traffic selects connection lifetime and
// TLS, while -stream and -upload count long transfers of -stream-mib MiB.
// Real VLESS comparison: add -traffic keepalive-https -peer grpc|grpc-tls (or
// reality-vision) -xray /absolute/path/to/xray. Each core uses its adjacent
// client helper, with OPEN_SURGE_XRAY available for standalone builds.
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	prng "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const official = "127.0.0.1:6152"
const agent = "OpenSurgeLoopbackBenchmark/1"

type payload struct {
	data   []byte
	digest [32]byte
}
type bench struct {
	peerAuthority    string
	peerRequests     atomic.Uint64
	origin           string
	scheme           string
	originStreamMbps int
	uploadMbps       int
	roots            *x509.CertPool
	connections      atomic.Uint64
	payloads         map[string]payload
	requests         atomic.Uint64
	sequence         atomic.Uint64
}
type path struct {
	authority   string
	name        string
	client      *http.Client
	fresh       bool
	connections *atomic.Uint64
}
type observation struct {
	ns      int64
	problem string
}
type stats struct {
	Attempts, Successes, OriginRequests     int
	ClientConnections, OriginConnections    uint64
	Seconds                                 float64
	Errors                                  map[string]int `json:",omitempty"`
	P50ms, P95ms, RequestsPerSec, MiBPerSec *float64       `json:",omitempty"`
}
type batch struct {
	requests                 []observation
	elapsed                  time.Duration
	origin                   uint64
	clientConns, originConns uint64
}
type round struct {
	FirstPermutationIndex *int               `json:",omitempty"`
	SerialNanoseconds     map[string][]int64 `json:",omitempty"`
	Order                 []string
	Results               map[string]map[string]stats
}
type interval struct{ Estimate, Lower95, Upper95 float64 }
type report struct {
	Peer                                                         *peerReport `json:",omitempty"`
	Traffic                                                      string
	DirectBaseline                                               bool
	StreamMiB, StreamPerRound, UploadPerRound                    int
	OriginStreamMbps, UploadMbps                                 int
	InterleavedSerial                                            bool                `json:",omitempty"`
	TripletPermutations                                          [][]string          `json:",omitempty"`
	ThirdSHA256                                                  string              `json:",omitempty"`
	FixedP95ChangePercent                                        map[string]interval `json:",omitempty"`
	RoundPauseSeconds                                            float64             `json:",omitempty"`
	ComparisonSHA256                                             string              `json:",omitempty"`
	DomainRules                                                  int
	SelectionNodes                                               int `json:",omitempty"`
	OpenOnly                                                     bool
	Label, UTC, CoreSHA256, Go, Platform, VendorMode             string
	VendorRoute                                                  map[string]string
	Concurrency, ShortPerRound, ConcurrentPerRound, BulkPerRound int
	Warmup                                                       map[string]stats
	Rounds                                                       []round
	Aggregate                                                    map[string]map[string]stats
}

// Mbps is decimal. 8 bits/byte divided by 1,000,000 bits/s gives 8,000 ns
// per byte at 1 Mbps. The benchmark caps a payload at 128 MiB.
func streamDuration(bytes, mbps int) time.Duration {
	return time.Duration(int64(bytes) * 8000 / int64(mbps))
}

const paceChunk = 64 << 10

// The absolute deadline is the time by which this cumulative payload size
// could have been sent at the selected rate, including the final chunk.
func waitForBytes(ctx context.Context, start time.Time, end, mbps int) error {
	delay := time.Until(start.Add(streamDuration(end, mbps)))
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func writePacedStream(ctx context.Context, w io.Writer, data []byte, mbps int) {
	start := time.Now()
	for sent := 0; sent < len(data); {
		end := min(sent+paceChunk, len(data))
		if waitForBytes(ctx, start, end, mbps) != nil {
			return
		}
		n, err := w.Write(data[sent:end])
		if err != nil || n != end-sent {
			return
		}
		sent = end
	}
}

// Each POST body paces bytes at the client as its HTTP transport reads them.
// Close may be called concurrently by the transport and must unblock Read.
type pacedUpload struct {
	data         []byte
	offset, mbps int
	start        time.Time
	ctx          context.Context
	cancel       context.CancelFunc
}

func newPacedUpload(data []byte, mbps int) io.ReadCloser {
	ctx, cancel := context.WithCancel(context.Background())
	return &pacedUpload{data: data, mbps: mbps, ctx: ctx, cancel: cancel}
}
func (u *pacedUpload) Read(dst []byte) (int, error) {
	if u.offset == len(u.data) {
		return 0, io.EOF
	}
	if len(dst) == 0 {
		return 0, nil
	}
	if u.start.IsZero() {
		u.start = time.Now()
	}
	end := u.offset + min(len(dst), len(u.data)-u.offset, paceChunk)
	if err := waitForBytes(u.ctx, u.start, end, u.mbps); err != nil {
		return 0, err
	}
	n := copy(dst, u.data[u.offset:end])
	u.offset += n
	return n, nil
}
func (u *pacedUpload) Close() error { u.cancel(); return nil }

func newBench(useTLS bool, streamMiB int, upload bool, originStreamMbps, uploadMbps int, peerAuthority string) (*bench, func(), error) {
	b := &bench{scheme: "http", peerAuthority: peerAuthority, originStreamMbps: originStreamMbps, uploadMbps: uploadMbps, payloads: make(map[string]payload)}
	sizes := map[string]int{"short": 96, "bulk": 1 << 20}
	if streamMiB > 0 {
		sizes["stream"] = streamMiB << 20
	}
	for key, n := range sizes {
		buf := make([]byte, n)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		b.payloads[key] = payload{buf, sha256.Sum256(buf)}
	}
	if upload {
		b.payloads["upload"] = b.payloads["stream"]
	}
	srv := &http.Server{ReadHeaderTimeout: 3 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		p, ok := b.payloads[key]
		if !ok || (key == "upload" && r.Method != http.MethodPost) || (key != "upload" && r.Method != http.MethodGet) {
			http.NotFound(w, r)
			return
		}
		b.requests.Add(1)
		if peerAuthority != "" && r.Host == peerAuthority {
			b.peerRequests.Add(1)
		}
		if key == "upload" {
			h := sha256.New()
			want := int64(len(p.data))
			n, err := io.Copy(h, io.LimitReader(r.Body, want+1))
			if err != nil || n != want || !bytes.Equal(h.Sum(nil), p.digest[:]) {
				http.Error(w, "upload length or SHA-256 mismatch", http.StatusBadRequest)
				return
			}
			// A successful upload receives only the digest verified by the origin.
			p.data = p.digest[:]
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(p.data)))
		if key == "stream" && originStreamMbps > 0 {
			writePacedStream(r.Context(), w, p.data, originStreamMbps)
			return
		}
		_, _ = w.Write(p.data)
	})}
	srv.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			b.connections.Add(1)
		}
	}
	if useTLS {
		fixture := httptest.NewUnstartedServer(srv.Handler)
		fixture.Config = srv
		fixture.TLS = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
		fixture.StartTLS()
		b.scheme = "https"
		b.origin = fixture.Listener.Addr().String()
		b.roots = x509.NewCertPool()
		b.roots.AddCert(fixture.Certificate())
		return b, fixture.Close, nil
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	b.origin = ln.Addr().String()
	go srv.Serve(ln)
	return b, func() { srv.Close() }, nil
}

// The peer has one possible outbound destination: the private benchmark origin.
// The URL requested through a core points at a different loopback port. Reaching
// the origin with that authority requires the reference peer's redirect.
type peerReport struct {
	Mode, ServerSHA256, BaselineHelperSHA256, CandidateHelperSHA256      string
	ExpectedOriginRequests, ObservedOriginRequests, DirectBypassAttempts uint64
}

func coreXray(binary string) (string, error) {
	adjacent, err := filepath.Abs(filepath.Join(filepath.Dir(binary), "xray"))
	if err != nil {
		return "", err
	}
	if f, err := os.Stat(adjacent); err == nil && f.Mode().IsRegular() && f.Mode().Perm()&0111 != 0 {
		return adjacent, nil
	}
	fallback := os.Getenv("OPEN_SURGE_XRAY")
	if !filepath.IsAbs(fallback) {
		return "", errors.New("peer benchmark requires xray adjacent to each core or an absolute OPEN_SURGE_XRAY")
	}
	return fallback, nil
}

// The gRPC peer's outer TLS certificate is unique to the run. Clients use
// the leaf DER fingerprint; the private key travels only in the peer's stdin.
func addPeerGRPCTLS(policy, stream map[string]any) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	pemLines := func(kind string, data []byte) []string {
		block := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})
		return strings.Split(strings.TrimSpace(string(block)), "\n")
	}
	stream["security"] = "tls"
	stream["tlsSettings"] = map[string]any{
		"minVersion": "1.3", "maxVersion": "1.3", "alpn": []string{"h2"},
		"certificates": []any{map[string]any{"certificate": pemLines("CERTIFICATE", der), "key": pemLines("PRIVATE KEY", keyDER)}},
	}
	policy["tls"], policy["servername"], policy["alpn"] = true, "localhost", []string{"h2"}
	policy["tls-cert-sha256"] = fmt.Sprintf("%x", sha256.Sum256(der))
	return nil
}

func privatePeer(binary, mode, origin string) (map[string]any, func(), error) {
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	addr := probe.Addr().(*net.TCPAddr)
	probe.Close()
	var uid [16]byte
	if _, err := rand.Read(uid[:]); err != nil {
		return nil, nil, err
	}
	uid[6] = (uid[6] & 15) | 64
	uid[8] = (uid[8] & 63) | 128
	id := fmt.Sprintf("%x-%x-%x-%x-%x", uid[:4], uid[4:6], uid[6:8], uid[8:10], uid[10:])
	policy := map[string]any{"name": "benchmark-peer", "server": "127.0.0.1", "port": addr.Port, "type": "vless", "uuid": id}
	user := map[string]string{"id": id}
	stream := map[string]any{}
	var cover *httptest.Server
	if mode == "grpc" || mode == "grpc-tls" {
		const service = "OpenSurgeBench"
		stream["network"], stream["grpcSettings"] = "grpc", map[string]string{"serviceName": service}
		policy["transport"], policy["grpc-service-name"] = "grpc", service
		if mode == "grpc-tls" {
			if err := addPeerGRPCTLS(policy, stream); err != nil {
				return nil, nil, err
			}
		}
	} else {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		var sid [8]byte
		if _, err := rand.Read(sid[:]); err != nil {
			return nil, nil, err
		}
		short := fmt.Sprintf("%x", sid)
		cover = httptest.NewUnstartedServer(http.NotFoundHandler())
		cover.EnableHTTP2 = true
		cover.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		cover.StartTLS()
		user["flow"], policy["flow"] = "xtls-rprx-vision", "xtls-rprx-vision"
		stream["network"], stream["security"] = "tcp", "reality"
		stream["realitySettings"] = map[string]any{
			"target": cover.Listener.Addr().String(), "serverNames": []string{"localhost"},
			"privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()), "shortIds": []string{short},
		}
		policy["tls"], policy["servername"], policy["client-fingerprint"] = true, "localhost", "chrome"
		policy["reality-public-key"], policy["reality-short-id"] = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), short
	}
	cfg := map[string]any{
		"log": map[string]string{"loglevel": "warning"},
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": addr.Port, "protocol": "vless", "streamSettings": stream,
			"settings": map[string]any{"decryption": "none", "clients": []any{user}}}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]string{"redirect": origin}}},
	}
	stop, err := ownedXray(binary, cfg, addr.String())
	if err != nil {
		if cover != nil {
			cover.Close()
		}
		return nil, nil, err
	}
	return policy, func() {
		stop()
		if cover != nil {
			cover.Close()
		}
	}, nil
}

// Preserve a separate lifetime descriptor even after the peer reads its config
// from stdin. Parent death closes the descriptor and the supervisor reaps Xray.
func ownedXray(binary string, cfg map[string]any, addr string) (func(), error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	const supervisor = `exec 4<&0
"$1" run -config stdin: <&4 4<&- 3<&- &
child=$!
exec 4<&-
( IFS= read -r ignored <&3; kill "$child" 2>/dev/null ) &
guard=$!
exec 3<&-
wait "$child"
status=$?
kill "$guard" 2>/dev/null
wait "$guard" 2>/dev/null
exit "$status"`
	cmd := exec.Command("/bin/sh", "-c", supervisor, "benchmark-xray", binary)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(data), os.Stderr, os.Stderr
	cmd.ExtraFiles = []*os.File{r}
	err = cmd.Start()
	r.Close()
	if err != nil {
		w.Close()
		return nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := func() { w.Close(); <-done }
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		select {
		case <-done:
			stop()
			return nil, errors.New("reference Xray exited during startup")
		default:
		}
		if conn, err := net.DialTimeout("tcp4", addr, 50*time.Millisecond); err == nil {
			conn.Close()
			return stop, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	stop()
	return nil, errors.New("reference Xray did not listen")
}

func startCore(binary string, domainRules, selectionNodes int, policy map[string]any) (string, func(), error) {
	dir, err := os.MkdirTemp("", "open-surge-bench-core-")
	if err != nil {
		return "", nil, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	endpoint := probe.Addr().(*net.TCPAddr)
	probe.Close()
	rules := make([]string, 0, domainRules+1)
	for i := 0; i < domainRules; i++ {
		kind := "DOMAIN"
		if i%2 != 0 {
			kind = "DOMAIN-SUFFIX"
		}
		rules = append(rules, fmt.Sprintf("%s,miss-%d.bench.invalid,REJECT", kind, i))
	}
	cfg := map[string]any{"mixed-port": endpoint.Port, "bind-address": "127.0.0.1", "mode": "rule"}
	var helper string
	final := "DIRECT"
	if policy != nil {
		final = "benchmark-peer"
		cfg["proxies"] = []any{policy}
		helper, err = coreXray(binary)
		if err != nil {
			return "", nil, err
		}
	}
	if selectionNodes > 0 {
		// A large subscription with the chosen DIRECT entry at the end of the
		// manual group exercises policy selection on every plaintext request.
		proxies := make([]map[string]any, selectionNodes)
		members := make([]string, 0, selectionNodes+1)
		for i := range proxies {
			name := fmt.Sprintf("local-node-%04d", i)
			proxies[i] = map[string]any{"name": name, "type": "http", "server": "127.0.0.1", "port": 1}
			members = append(members, name)
		}
		cfg["proxies"] = proxies
		cfg["mode"] = "global"
		cfg["proxy-groups"] = []map[string]any{{"name": "manual", "type": "select", "proxies": append(members, "DIRECT")}}
		if err = os.WriteFile(filepath.Join(dir, "selections.json"), []byte(`{"GLOBAL":"manual","manual":"DIRECT"}`), 0600); err != nil {
			return "", nil, err
		}
	}
	cfg["rules"] = append(rules, "MATCH,"+final)
	raw, _ := json.Marshal(cfg)
	file := filepath.Join(dir, "config.json")
	if err = os.WriteFile(file, raw, 0600); err != nil {
		return "", nil, err
	}
	cmd := exec.Command(binary, "-f", file, "-d", dir, "-parent-stdin")
	if helper != "" {
		cmd.Env = append(os.Environ(), "OPEN_SURGE_XRAY="+helper)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", nil, err
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		stdin.Close()
		return "", nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := func() {
		stdin.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cmd.Process.Kill()
			<-done
		}
		os.RemoveAll(dir)
	}
	for n := 0; n < 150; n++ {
		select {
		case <-done:
			stop()
			return "", nil, errors.New("private core exited before startup")
		default:
		}
		c, e := net.DialTimeout("tcp4", endpoint.String(), 50*time.Millisecond)
		if e == nil {
			c.Close()
			ok = true
			return endpoint.String(), stop, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	return "", nil, errors.New("private core startup timed out")
}
func (b *bench) client(name, endpoint string, proxied, fresh bool, workers int) path {
	connections := new(atomic.Uint64)
	tr := &http.Transport{MaxIdleConnsPerHost: workers, DisableKeepAlives: fresh, DisableCompression: true, DialContext: func(ctx context.Context, _ string, address string) (net.Conn, error) {
		if address != endpoint {
			return nil, fmt.Errorf("unexpected dial endpoint")
		}
		conn, err := new(net.Dialer).DialContext(ctx, "tcp4", endpoint)
		if err == nil {
			connections.Add(1)
		}
		return conn, err
	}}
	if b.roots != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: b.roots, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	}
	if proxied {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: endpoint})
	}
	c := &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authority := b.origin
	if proxied && b.peerAuthority != "" {
		authority = b.peerAuthority
	}
	return path{name: name, authority: authority, client: c, fresh: fresh, connections: connections}
}
func (b *bench) request(p path, key string) observation {
	expect := b.payloads[key]
	method := http.MethodGet
	var body io.Reader
	if key == "upload" {
		method = http.MethodPost
		body = bytes.NewReader(expect.data)
	}
	req, _ := http.NewRequest(method, b.scheme+"://"+p.authority+"/"+key+"?request="+strconv.FormatUint(b.sequence.Add(1), 10), body)
	// NewRequest has already recorded bytes.Reader's exact Content-Length.
	if key == "upload" && b.uploadMbps > 0 {
		req.GetBody = func() (io.ReadCloser, error) { return newPacedUpload(expect.data, b.uploadMbps), nil }
		req.Body, _ = req.GetBody()
	}
	req.Close = p.fresh
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", agent)
	client := p.client
	var rate int
	switch key {
	case "stream":
		rate = b.originStreamMbps
	case "upload":
		rate = b.uploadMbps
	}
	if rate > 0 {
		// Keep the normal timeout margin after allowing for deliberate pacing.
		paced := *client
		paced.Timeout += streamDuration(len(expect.data), rate)
		client = &paced
	}
	start := time.Now()
	res, err := client.Do(req)
	if err != nil {
		var oe *url.Error
		if errors.As(err, &oe) {
			err = oe.Err
		}
		return observation{problem: err.Error()}
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return observation{problem: "HTTP " + strconv.Itoa(res.StatusCode)}
	}
	if key == "upload" {
		receipt, err := io.ReadAll(io.LimitReader(res.Body, sha256.Size+1))
		if err != nil || !bytes.Equal(receipt, expect.digest[:]) {
			return observation{problem: "missing or incorrect upload acknowledgment"}
		}
		return observation{ns: time.Since(start).Nanoseconds()}
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(res.Body, int64(len(expect.data)+1)))
	if err != nil {
		return observation{problem: err.Error()}
	}
	if n != int64(len(expect.data)) || !bytes.Equal(hash.Sum(nil), expect.digest[:]) {
		return observation{problem: "body length or SHA-256 mismatch"}
	}
	return observation{ns: time.Since(start).Nanoseconds()}
}
func (b *bench) run(p path, key string, n, workers int) batch {
	out := make([]observation, n)
	prev := b.requests.Load()
	clientBefore, originBefore := p.connections.Load(), b.connections.Load()
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for range min(n, workers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				out[i] = b.request(p, key)
			}
		}()
	}
	wg.Wait()
	return batch{requests: out, elapsed: time.Since(start), origin: b.requests.Load() - prev,
		clientConns: p.connections.Load() - clientBefore, originConns: b.connections.Load() - originBefore}
}

// Each triplet finishes on all three binaries before the next starts. Cycling
// the six permutations gives every binary each position twice per six triplets.
func (b *bench) interleave(paths []path, permutations [][]int, offset, count int) []batch {
	batches := make([]batch, len(paths))
	for j := 0; j < count; j++ {
		for _, i := range permutations[(offset+j)%len(permutations)] {
			v := &batches[i]
			before := b.requests.Load()
			clientBefore, originBefore := paths[i].connections.Load(), b.connections.Load()
			start := time.Now()
			o := b.request(paths[i], "short")
			v.elapsed += time.Since(start)
			v.origin += b.requests.Load() - before
			v.clientConns += paths[i].connections.Load() - clientBefore
			v.originConns += b.connections.Load() - originBefore
			v.requests = append(v.requests, o)
		}
	}
	return batches
}
func describe(runs []batch, size int) stats {
	s := stats{Errors: map[string]int{}}
	var ns []int64
	for _, v := range runs {
		s.Seconds += v.elapsed.Seconds()
		s.OriginRequests += int(v.origin)
		s.ClientConnections += v.clientConns
		s.OriginConnections += v.originConns
		for _, o := range v.requests {
			s.Attempts++
			if o.problem != "" {
				s.Errors[o.problem]++
				continue
			}
			ns = append(ns, o.ns)
		}
	}
	s.Successes = len(ns)
	if len(ns) == 0 {
		return s
	}
	slices.Sort(ns)
	quant := func(q float64) *float64 { v := float64(ns[int(math.Ceil(q*float64(len(ns))))-1]) / 1e6; return &v }
	s.P50ms = quant(.5)
	s.P95ms = quant(.95)
	rate := float64(len(ns)) / s.Seconds
	s.RequestsPerSec = &rate
	if size >= 1<<20 {
		v := rate * float64(size) / (1 << 20)
		s.MiBPerSec = &v
	}
	return s
}

// The native client's own public, read-only evaluator checks its current policy
// for the exact loopback origin before any measured traffic enters the listener.
func vendorRules(cli, origin string) (string, map[string]string, error) {
	get := func(args ...string) (map[string]any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		out, e := exec.CommandContext(ctx, cli, append([]string{"--raw"}, args...)...).Output()
		if e != nil {
			return nil, e
		}
		var obj map[string]any
		e = json.Unmarshal(out, &obj)
		return obj, e
	}
	state, e := get("mode", "get")
	if e != nil {
		return "", nil, e
	}
	mode, _ := state["mode"].(string)
	if mode != "direct" && mode != "rule" {
		return mode, nil, fmt.Errorf("original outbound mode %q is not a direct/rule mode", mode)
	}
	exe, e := os.Executable()
	if e != nil {
		return mode, nil, e
	}
	matched := map[string]string{}
	for _, key := range []string{"short", "bulk"} {
		if mode == "direct" {
			matched[key] = "DIRECT"
			continue
		}
		obj, e := get("rule", "match", "http://"+origin+"/"+key, "listen-port=6152", "protocol=HTTP", "source-address=127.0.0.1", "user-agent="+agent, "process-path="+exe)
		if e != nil {
			return mode, nil, e
		}
		policy, _ := obj["policy"].(string)
		if policy != "DIRECT" && !strings.HasPrefix(policy, "REJECT") {
			return mode, nil, fmt.Errorf("original candidate policy %q is not DIRECT/REJECT", policy)
		}
		matched[key] = policy
	}
	return mode, matched, nil
}

// Bootstrap whole paired rounds, so measurements taken in a shared time block
// stay together. Use a fixed seed; no interval is published on partial data.
func pairedP95(rounds []round, perRound int) map[string]interval {
	names := []string{"baseline", "candidate", "fixed"}
	for _, rd := range rounds {
		for _, name := range names {
			if len(rd.SerialNanoseconds[name]) != perRound {
				return nil
			}
		}
	}
	indices := make([]int, len(rounds))
	for i := range indices {
		indices[i] = i
	}
	observations := make([]int64, 0, len(rounds)*perRound)
	p95 := func(name string) float64 {
		observations = observations[:0]
		for _, i := range indices {
			observations = append(observations, rounds[i].SerialNanoseconds[name]...)
		}
		slices.Sort(observations)
		return float64(observations[int(math.Ceil(.95*float64(len(observations))))-1])
	}
	percent := func(fixed, before float64) float64 { return 100 * (fixed/before - 1) }
	fixed := p95("fixed")
	result := map[string]interval{}
	for _, name := range names[:2] {
		result[name] = interval{Estimate: percent(fixed, p95(name))}
	}
	// Each draw repeats six whole rounds with replacement and recomputes the
	// pooled nearest-rank p95 on all 900 selected requests for each version.
	const replicates = 5000
	draws := map[string][]float64{}
	rng := prng.New(prng.NewPCG(20261123, 1))
	for range replicates {
		for i := range indices {
			indices[i] = rng.IntN(len(rounds))
		}
		fixed := p95("fixed")
		for _, name := range names[:2] {
			draws[name] = append(draws[name], percent(fixed, p95(name)))
		}
	}
	for _, name := range names[:2] {
		values := draws[name]
		slices.Sort(values)
		v := result[name]
		v.Lower95 = values[int(math.Ceil(.025*replicates))-1]
		v.Upper95 = values[int(math.Ceil(.975*replicates))-1]
		result[name] = v
	}
	return result
}
func binaryDigest(filename string) (string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
func run() error {
	binary := flag.String("core", "", "path to the built core")
	label := flag.String("label", "run", "artifact identifier")
	cli := flag.String("surge-cli", "/Applications/Surge.app/Contents/Applications/surge-cli", "installed original public CLI")
	short := flag.Int("short", 45, "serial short requests per block")
	conc := flag.Int("concurrent", 160, "concurrent short requests per block")
	bulk := flag.Int("bulk", 8, "serial 1 MiB requests per block")
	workers := flag.Int("workers", 8, "workers for concurrent requests")
	selectionNodes := flag.Int("selection-nodes", 0, "number of placeholder nodes in a GLOBAL -> manual -> DIRECT subscription selection test")
	domainRules := flag.Int("domain-rules", 0, "deterministic DOMAIN and DOMAIN-SUFFIX misses before MATCH,DIRECT")
	openOnly := flag.Bool("open-only", false, "measure only the isolated core; the installed proxy is not accessed")
	compareCore := flag.String("compare-core", "", "in open-only mode start a second private core and alternate old/new measurement order")
	thirdCore := flag.String("third-core", "", "add a third private core (fixed); requires -compare-core and -open-only")
	roundPause := flag.Duration("round-pause", 0, "unmeasured pause before each round to replenish ephemeral ports in long fresh-connection runs")
	interleave := flag.Bool("interleave-serial", false, "measure serial requests in balanced triplets across three private cores before concurrent and bulk stages")
	directBaseline := flag.Bool("direct-baseline", false, "add a raw direct path to the isolated old/new comparison (-open-only -compare-core)")
	traffic := flag.String("traffic", "fresh-http", "fresh-http, keepalive-http, or keepalive-https (TLS 1.3/HTTP 1.1; CONNECT for proxy paths)")
	streamMiB := flag.Int("stream-mib", 16, "response body size in MiB for sustained transfers")
	stream := flag.Int("stream", 0, "serial sustained transfers per round")
	upload := flag.Int("upload", 0, "serial sustained POSTs per round, using -stream-mib; origin verifies length and SHA-256")
	originMbps := flag.Int("origin-mbps", 0, "origin pace per single sustained GET (-stream) in decimal Mbps; 0 means unlimited; no effect on other transfers")
	uploadMbps := flag.Int("upload-mbps", 0, "client pace per individual sustained POST (-upload) in decimal Mbps; 0 means unlimited")
	peerMode := flag.String("peer", "", "local VLESS reference peer: grpc (h2c), grpc-tls (pinned TLS 1.3), or reality-vision (requires -open-only -direct-baseline -traffic keepalive-https)")
	xray := flag.String("xray", "", "absolute path to the reference Xray executable for -peer")
	flag.Parse()
	if *selectionNodes < 0 || *selectionNodes > 32768 || (*selectionNodes > 0 && (!*openOnly || *peerMode != "" || *domainRules != 0)) {
		return errors.New("-selection-nodes accepts 0–32768 and requires -open-only without -peer or -domain-rules")
	}
	if *peerMode != "" {
		if !slices.Contains([]string{"grpc", "grpc-tls", "reality-vision"}, *peerMode) || !*openOnly || !*directBaseline || *traffic != "keepalive-https" || !filepath.IsAbs(*xray) {
			return errors.New("use -peer grpc|grpc-tls|reality-vision with absolute -xray, -open-only -direct-baseline and -traffic keepalive-https")
		}
	} else if *xray != "" {
		return errors.New("-xray requires -peer")
	}
	if *originMbps < 0 || (*originMbps > 0 && *stream < 1) {
		return errors.New("-origin-mbps must be nonnegative and requires -stream when enabled")
	}
	if *uploadMbps < 0 || (*uploadMbps > 0 && *upload < 1) {
		return errors.New("-upload-mbps must be nonnegative and requires -upload when enabled")
	}
	if *directBaseline && (!*openOnly || *compareCore == "" || *thirdCore != "") {
		return errors.New("-direct-baseline requires -open-only and -compare-core and cannot be used with -third-core")
	}
	switch *traffic {
	case "fresh-http", "keepalive-http", "keepalive-https":
	default:
		return errors.New("invalid -traffic scenario")
	}
	if !*openOnly && (*traffic != "fresh-http" || *stream != 0 || *upload != 0) {
		return errors.New("persistent or sustained workloads require -open-only")
	}
	if *stream < 0 || *upload < 0 || *streamMiB < 1 || *streamMiB > 128 {
		return errors.New("choose a nonnegative stream count and a size of 1–128 MiB")
	}
	if *interleave && ((*thirdCore == "" && !*directBaseline) || *short%6 != 0) {
		return errors.New("-interleave-serial requires three paths (-third-core or -direct-baseline) and a multiple of six serial requests")
	}
	if *roundPause < 0 {
		return errors.New("choose a nonnegative round pause")
	}
	if *thirdCore != "" && *compareCore == "" {
		return errors.New("-third-core requires -compare-core")
	}
	if *compareCore != "" && !*openOnly {
		return errors.New("-compare-core requires -open-only")
	}
	if *binary == "" || min(*short, *conc, *workers) < 1 || *bulk < 0 || *domainRules < 0 {
		return errors.New("choose a core and positive short/concurrent workloads, and nonnegative bulk and domain-rule counts")
	}
	digest, e := binaryDigest(*binary)
	if e != nil {
		return e
	}
	streamSize := 0
	if *stream > 0 || *upload > 0 {
		streamSize = *streamMiB
	}
	var guardAuthority string
	var directBypasses atomic.Uint64
	var evidence *peerReport
	if *peerMode != "" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer ln.Close()
		guardAuthority = ln.Addr().String()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				directBypasses.Add(1)
				conn.Close()
			}
		}()
		evidence = &peerReport{Mode: *peerMode}
		evidence.ServerSHA256, e = binaryDigest(*xray)
		if e != nil {
			return e
		}
		for _, item := range []struct {
			core   string
			digest *string
		}{
			{*binary, &evidence.BaselineHelperSHA256},
			{*compareCore, &evidence.CandidateHelperSHA256},
		} {
			helper, err := coreXray(item.core)
			if err != nil {
				return err
			}
			*item.digest, err = binaryDigest(helper)
			if err != nil {
				return err
			}
		}
	}
	b, stop, e := newBench(*traffic == "keepalive-https", streamSize, *upload > 0, *originMbps, *uploadMbps, guardAuthority)
	if e != nil {
		return e
	}
	defer stop()
	var policy map[string]any
	if evidence != nil {
		var stopPeer func()
		policy, stopPeer, e = privatePeer(*xray, *peerMode, b.origin)
		if e != nil {
			return e
		}
		defer stopPeer()
	}
	endpoint, stopCore, e := startCore(*binary, *domainRules, *selectionNodes, policy)
	if e != nil {
		return e
	}
	defer stopCore()
	var mode string
	var routes map[string]string
	client := func(name, addr string, proxy bool) path {
		return b.client(name, addr, proxy, *traffic == "fresh-http", *workers)
	}
	paths := []path{client("open", endpoint, true)}
	orders := [][]int{{0}, {0}, {0}, {0}, {0}, {0}}
	var compareDigest, thirdDigest string
	triples := [][]int{{0, 1, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}, {1, 0, 2}, {0, 2, 1}}
	if *compareCore != "" {
		compareDigest, e = binaryDigest(*compareCore)
		if e != nil {
			return e
		}
		second, stopSecond, e := startCore(*compareCore, *domainRules, *selectionNodes, policy)
		if e != nil {
			return e
		}
		defer stopSecond()
		paths = []path{client("baseline", endpoint, true), client("candidate", second, true)}
		orders = [][]int{{0, 1}, {1, 0}, {0, 1}, {1, 0}, {0, 1}, {1, 0}}
	}
	if *directBaseline {
		paths = append([]path{client("direct", b.origin, false)}, paths...)
		orders = triples
	}
	if *thirdCore != "" {
		thirdDigest, e = binaryDigest(*thirdCore)
		if e != nil {
			return e
		}
		third, stopThird, e := startCore(*thirdCore, *domainRules, *selectionNodes, nil)
		if e != nil {
			return e
		}
		defer stopThird()
		paths = append(paths, client("fixed", third, true))
		orders = triples
	}
	if !*openOnly {
		mode, routes, e = vendorRules(*cli, b.origin)
		if e != nil {
			return fmt.Errorf("original preflight: %w", e)
		}
		paths = []path{client("direct", b.origin, false), paths[0], client("original", official, true)}
		orders = triples
	}
	for _, p := range paths {
		defer p.client.CloseIdleConnections()
	}
	report := report{
		Peer:  evidence,
		Label: *label, UTC: time.Now().UTC().Format(time.RFC3339),
		Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH,
		CoreSHA256: digest, ComparisonSHA256: compareDigest, ThirdSHA256: thirdDigest,
		Traffic: *traffic, DirectBaseline: *directBaseline, OpenOnly: *openOnly,
		VendorMode: mode, VendorRoute: routes, DomainRules: *domainRules, SelectionNodes: *selectionNodes,
		InterleavedSerial: *interleave, RoundPauseSeconds: roundPause.Seconds(),
		Concurrency: *workers, ShortPerRound: *short, ConcurrentPerRound: *conc,
		BulkPerRound: *bulk, OriginStreamMbps: *originMbps, UploadMbps: *uploadMbps, StreamMiB: streamSize, StreamPerRound: *stream, UploadPerRound: *upload,
		Warmup: map[string]stats{}, Aggregate: map[string]map[string]stats{},
	}
	if *interleave {
		for _, perm := range triples {
			var names []string
			for _, i := range perm {
				names = append(names, paths[i].name)
			}
			report.TripletPermutations = append(report.TripletPermutations, names)
		}
	}
	agg := map[string]map[string][]batch{}
	enabled := map[string]bool{}
	for _, p := range paths {
		v := b.run(p, "short", 3, 1)
		warm := describe([]batch{v}, 96)
		report.Warmup[p.name] = warm
		enabled[p.name] = warm.Successes > 0
		if !enabled[p.name] && p.name != "original" {
			return fmt.Errorf("%s failed warmup: %v", p.name, warm.Errors)
		}
		agg[p.name] = map[string][]batch{}
	}
	for roundIndex, order := range orders {
		time.Sleep(*roundPause)
		rd := round{Results: map[string]map[string]stats{}}
		if *thirdCore != "" || *interleave {
			rd.SerialNanoseconds = make(map[string][]int64)
		}
		var serial []batch
		if *interleave {
			offset := roundIndex % len(triples)
			rd.FirstPermutationIndex = &offset
			serial = b.interleave(paths, triples, offset, *short)
		}
		for _, i := range order {
			p := paths[i]
			rd.Order = append(rd.Order, p.name)
			if !enabled[p.name] {
				continue
			}
			rd.Results[p.name] = map[string]stats{}
			for _, stage := range []struct {
				name, key       string
				count, parallel int
			}{
				{"serial", "short", *short, 1}, {"concurrent", "short", *conc, *workers},
				{"bulk", "bulk", *bulk, 1}, {"stream", "stream", *stream, 1},
				{"upload", "upload", *upload, 1},
			} {
				if stage.count == 0 {
					continue
				}
				var v batch
				if *interleave && stage.name == "serial" {
					v = serial[i]
				} else {
					v = b.run(p, stage.key, stage.count, stage.parallel)
				}
				if rd.SerialNanoseconds != nil && stage.name == "serial" {
					for _, o := range v.requests {
						if o.problem == "" {
							rd.SerialNanoseconds[p.name] = append(rd.SerialNanoseconds[p.name], o.ns)
						}
					}
				}
				agg[p.name][stage.name] = append(agg[p.name][stage.name], v)
				rd.Results[p.name][stage.name] = describe([]batch{v}, len(b.payloads[stage.key].data))
			}
		}
		report.Rounds = append(report.Rounds, rd)
	}
	for who, stages := range agg {
		report.Aggregate[who] = map[string]stats{}
		for stage, runs := range stages {
			size := 96
			if stage == "bulk" || stage == "stream" || stage == "upload" {
				size = len(b.payloads[stage].data)
			}
			report.Aggregate[who][stage] = describe(runs, size)
		}
	}
	if *thirdCore != "" {
		report.FixedP95ChangePercent = pairedP95(report.Rounds, *short)
	}
	if evidence != nil {
		for _, who := range []string{"baseline", "candidate"} {
			evidence.ExpectedOriginRequests += uint64(report.Warmup[who].Attempts)
			for _, v := range report.Aggregate[who] {
				evidence.ExpectedOriginRequests += uint64(v.Attempts)
			}
		}
		evidence.ObservedOriginRequests = b.peerRequests.Load()
		evidence.DirectBypassAttempts = directBypasses.Load()
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	if evidence != nil && (evidence.ExpectedOriginRequests != evidence.ObservedOriginRequests || evidence.DirectBypassAttempts != 0) {
		return errors.New("reference peer path validation failed, see JSON results")
	}
	if *directBaseline {
		for name, stages := range report.Aggregate {
			for stage, result := range stages {
				if result.Attempts != result.Successes || result.OriginRequests != result.Attempts {
					return fmt.Errorf("%s/%s: incomplete workload, see JSON results", name, stage)
				}
			}
		}
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
