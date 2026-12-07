package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elazarl/goproxy"
)

// This helper receives a configuration on stdin. Its listener and output are owned
// by one GUI session. Closing stdin ends all connections, including CONNECT tunnels.
type settings struct {
	Headers, Bodies, Maps []string
	Port                  int
	Upstream              int
	Directory             string
	Hosts                 []string
	Rewrites              string
	Capture               bool
	SkipVerify            bool
}
type rewrite struct {
	pattern             *regexp.Regexp
	replacement, action string
}

func isRejectAction(action string) bool {
	switch action {
	case "reject", "reject-200", "reject-img", "reject-tinygif", "reject-dict", "reject-array", "reject-no-drop":
		return true
	default:
		return false
	}
}

func rejectResponse(r *http.Request, action string) *http.Response {
	switch action {
	case "reject-200":
		return goproxy.NewResponse(r, "text/plain", http.StatusOK, "")
	case "reject-img", "reject-tinygif":
		return goproxy.NewResponse(r, "image/gif", http.StatusOK, string(tinyGIF))
	case "reject-dict":
		return goproxy.NewResponse(r, "application/json; charset=utf-8", http.StatusOK, "{}")
	case "reject-array":
		return goproxy.NewResponse(r, "application/json; charset=utf-8", http.StatusOK, "[]")
	default:
		return goproxy.NewResponse(r, "text/plain", http.StatusForbidden, "Rejected by URL rewrite")
	}
}

func compileRules(text string) ([]rewrite, error) {
	var result []rewrite
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) == 2 {
			if isRejectAction(parts[1]) {
				parts = []string{parts[0], "", parts[1]}
			} else {
				parts = append(parts, "header")
			}
		}
		if len(parts) != 3 {
			return nil, fmt.Errorf("rewrite line %d: expected pattern, replacement and action", i+1)
		}
		switch parts[2] {
		case "header", "302", "307":
		default:
			if !isRejectAction(parts[2]) {
				return nil, fmt.Errorf("unknown action on line %d", i+1)
			}
		}
		re, err := regexp.Compile(parts[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		result = append(result, rewrite{re, parts[1], parts[2]})
	}
	return result, nil
}

func matchMitmPattern(host, pattern string) bool {
	pattern = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(pattern)), ".")
	if pattern == "" {
		return false
	}
	if pattern == "*" || pattern == "**" {
		return true
	}
	if strings.HasPrefix(pattern, "**.") {
		suffix := pattern[2:]
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		if len(host) <= len(suffix) || !strings.HasSuffix(host, suffix) {
			return false
		}
		prefix := host[:len(host)-len(suffix)]
		return !strings.Contains(prefix, ".")
	}
	if strings.Contains(pattern, "*") {
		ok, err := path.Match(pattern, host)
		return err == nil && ok
	}
	return host == pattern
}

func shouldMitmHost(host string, hosts []string) bool {
	host = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(host)), ".")
	if host == "" {
		return false
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if strings.HasPrefix(h, "-") && matchMitmPattern(host, h[1:]) {
			return false
		}
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if !strings.HasPrefix(h, "-") && matchMitmPattern(host, h) {
			return true
		}
	}
	return false
}

func identity(folder string) (tls.Certificate, error) {
	path := filepath.Join(folder, "debug-ca.pem")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		if err != nil {
			return tls.Certificate{}, err
		}
		cert := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Open Surge Local Debug CA"},
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0)}
		der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
		if err != nil {
			return tls.Certificate{}, err
		}
		secret, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return tls.Certificate{}, err
		}
		public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		data = append(public, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})...)
		f, err := os.CreateTemp(folder, ".debug-ca-")
		if err != nil {
			return tls.Certificate{}, err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return tls.Certificate{}, err
		}
		if closeErr != nil {
			return tls.Certificate{}, closeErr
		}
		if err = os.Link(f.Name(), path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return identity(folder)
			}
			return tls.Certificate{}, err
		}
	} else if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(data, data)
}

type event struct {
	Kind                         string
	Port                         int    `json:",omitempty"`
	Method, URL, Status, Details string `json:",omitempty"`
}
type emitter struct {
	mu     sync.Mutex
	writer *json.Encoder
}

func (e *emitter) send(item event) { e.mu.Lock(); defer e.mu.Unlock(); _ = e.writer.Encode(item) }

type preview struct {
	io.ReadCloser
	encoding string
	maxCap   int
	text     bytes.Buffer
	finish   func(string)
	once     sync.Once
}

func (p *preview) Read(buf []byte) (int, error) {
	n, err := p.ReadCloser.Read(buf)
	limit := p.maxCap
	if limit <= 0 {
		limit = 8192
	}
	if n > 0 && p.text.Len() < limit {
		p.text.Write(buf[:min(n, limit-p.text.Len())])
	}
	return n, err
}
func (p *preview) Close() error {
	err := p.ReadCloser.Close()
	p.once.Do(func() {
		body := p.text.String()
		if p.encoding != "" && p.encoding != "identity" {
			body = decompressPreview(p.text.Bytes(), p.encoding, 8192)
		}
		p.finish(body)
	})
	return err
}

func formatHeaderSection(title string, h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString(title)
	b.WriteString(":\n")
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (m mock) response(r *http.Request) *http.Response {
	resp := goproxy.NewResponse(r, "application/octet-stream", m.code, "")
	for k, v := range m.headers {
		resp.Header[k] = slices.Clone(v)
	}
	resp.Body = io.NopCloser(bytes.NewReader(m.body))
	resp.ContentLength = int64(len(m.body))
	return resp
}

func newProxy(config settings, emitter *emitter) (*goproxy.ProxyHttpServer, error) {
	if config.Upstream < 1 || config.Upstream > 65535 {
		return nil, errors.New("invalid upstream port")
	}
	rules, err := compileRules(config.Rewrites)
	if err != nil {
		return nil, err
	}
	processor, err := parseProcessing(config)
	if err != nil {
		return nil, err
	}
	proxy := goproxy.NewProxyHttpServer()
	proxy.KeepAcceptEncoding = true
	upstream := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Upstream))}
	proxy.Tr = &http.Transport{Proxy: http.ProxyURL(upstream), DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout: 60 * time.Second, ResponseHeaderTimeout: 60 * time.Second}
	if config.SkipVerify {
		proxy.Tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	proxy.ConnectDial = proxy.NewConnectDialToProxy(upstream.String())
	proxy.Logger = log.New(io.Discard, "", 0)
	if len(config.Hosts) > 0 {
		hosts := make([]string, 0, len(config.Hosts))
		for _, h := range config.Hosts {
			h = strings.TrimSpace(strings.ToLower(h))
			if h == "" || h == "-" || strings.ContainsAny(h, "/: \t") {
				return nil, errors.New("enter hostnames or wildcard patterns, one per line")
			}
			hosts = append(hosts, h)
		}
		ca, err := identity(config.Directory)
		if err != nil {
			return nil, err
		}
		action := &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&ca)}
		proxy.OnRequest().HandleConnectFunc(func(authority string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
			host, _, err := net.SplitHostPort(authority)
			if err != nil {
				host = authority
			}
			if shouldMitmHost(host, hosts) {
				return action, authority
			}
			return goproxy.OkConnect, authority
		})
	}
	proxy.OnRequest().DoFunc(func(r *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		original := r.URL.String()
		ctx.UserData = original
		processor.applyHeaders("http-request", original, r.Header)
		for _, rule := range rules {
			if !rule.pattern.MatchString(original) {
				continue
			}
			if isRejectAction(rule.action) {
				return r, rejectResponse(r, rule.action)
			}
			dest := rule.pattern.ReplaceAllString(original, rule.replacement)
			u, err := url.Parse(dest)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			if rule.action == "header" {
				r.URL = u
				r.Host = u.Host
				break
			}
			code, _ := strconv.Atoi(rule.action)
			resp := goproxy.NewResponse(r, "text/plain", code, "")
			resp.Header.Set("Location", dest)
			return r, resp
		}
		target := r.URL.String()
		for _, m := range processor.mocks {
			if m.pattern.MatchString(target) {
				return r, m.response(r)
			}
		}
		reqEnc := contentEncoding(r.Header)
		if len(r.TransferEncoding) == 0 && r.Header.Get("Expect") == "" && r.Header.Get("Content-Range") == "" {
			body, length, decoded, err := processor.applyBodyEncoded("http-request", target, r.Body, reqEnc, 32<<20)
			if err != nil {
				return r, goproxy.NewResponse(r, "text/plain", 413, err.Error())
			}
			r.Body = body
			if length >= 0 {
				r.ContentLength = length
				r.Header.Del("Content-Length")
				clearBodyDigests(r.Header)
				clearBodyDigests(r.Trailer)
				if decoded {
					r.Header.Del("Content-Encoding")
				}
			}
		}
		return r, nil
	})
	proxy.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil || ctx.Req == nil {
			return resp
		}
		original, _ := ctx.UserData.(string)
		if original == "" {
			original = ctx.Req.URL.String()
		}
		processor.applyHeaders("http-response", original, resp.Header)
		respEnc := contentEncoding(resp.Header)
		hasBody := ctx.Req.Method != http.MethodHead && resp.StatusCode >= 200 && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusResetContent && resp.StatusCode != http.StatusNotModified
		if hasBody && resp.StatusCode != http.StatusPartialContent {
			body, length, decoded, err := processor.applyBodyEncoded("http-response", original, resp.Body, respEnc, 10<<20)
			if err != nil {
				return goproxy.NewResponse(ctx.Req, "text/plain", 502, "Response body read failed")
			}
			resp.Body = body
			if length >= 0 {
				resp.ContentLength = length
				resp.Header.Set("Content-Length", strconv.FormatInt(length, 10))
				resp.TransferEncoding = nil
				for _, fields := range []http.Header{resp.Header, resp.Trailer} {
					clearBodyDigests(fields)
					fields.Del("ETag")
					fields.Del("Last-Modified")
					fields.Del("Accept-Ranges")
				}
				resp.Header.Set("Accept-Ranges", "none")
				if decoded {
					resp.Header.Del("Content-Encoding")
				}
			}
		}
		if !config.Capture {
			return resp
		}
		item := event{Kind: "request", Method: ctx.Req.Method, URL: original, Status: strconv.Itoa(resp.StatusCode)}
		item.Details = formatHeaderSection("Request Headers", ctx.Req.Header) + formatHeaderSection("Response Headers", resp.Header)
		content := strings.ToLower(resp.Header.Get("Content-Type"))
		if hasBody && resp.Body != nil && supportedContentEncoding(respEnc) && (strings.HasPrefix(content, "text/") || strings.Contains(content, "json") || strings.Contains(content, "xml") || strings.Contains(content, "javascript")) {
			enc := contentEncoding(resp.Header)
			maxCap := 8192
			if enc != "" && enc != "identity" {
				maxCap = 64 << 10
			}
			resp.Body = &preview{ReadCloser: resp.Body, encoding: enc, maxCap: maxCap, finish: func(body string) { item.Details += "\n" + body; emitter.send(item) }}
		} else {
			emitter.send(item)
		}
		return resp
	})
	return proxy, nil
}

func serve(config settings, emitter *emitter) error {
	proxy, err := newProxy(config, emitter)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	emitter.send(event{Kind: "ready", Port: listener.Addr().(*net.TCPAddr).Port})
	server := http.Server{Handler: proxy, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	return server.Serve(listener)
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "--check" {
		var cfg settings
		raw, err := os.ReadFile(os.Args[2])
		if err == nil {
			err = json.Unmarshal(raw, &cfg)
		}
		if err == nil {
			_, err = compileRules(cfg.Rewrites)
		}
		if err == nil {
			_, err = parseProcessing(cfg)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--export-ca" {
		ca, err := identity(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate[0]})
		return
	}
	input := bufio.NewReaderSize(os.Stdin, 64<<10)
	line, err := input.ReadBytes('\n')
	if err != nil {
		return
	}
	var cfg settings
	emitter := &emitter{writer: json.NewEncoder(os.Stdout)}
	if err = json.Unmarshal(line, &cfg); err == nil {
		go func() { _, _ = io.Copy(io.Discard, input); os.Exit(0) }()
		err = serve(cfg, emitter)
	}
	if err != nil {
		emitter.send(event{Kind: "error", Details: err.Error()})
		os.Exit(1)
	}
}
