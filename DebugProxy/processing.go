package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// Standard 1x1 transparent GIF89a image (43 bytes).
var tinyGIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
	0x44, 0x01, 0x00, 0x3b,
}

// Go replacement templates use $$ for a literal dollar and $name or ${name}
// for a capture. All other bytes are literals.
var replacementToken = regexp.MustCompile(`\$\$|\$\{[\pL\p{Nd}_]+\}|\$[\pL\p{Nd}_]+`)

func (s rewrite) fitsBodyLimit(data []byte, limit int64) bool {
	size := int64(len(data))
	// Each literal byte can occur at most size+1 times. Across all matches
	// each reference can copy at most size bytes. Most bodies fit this bound.
	if int64(len(s.replacement)) <= (limit-size)/(size+1) {
		return true
	}
	var matches int64
	unmatched := int64(len(s.pattern.ReplaceAllFunc(data, func([]byte) []byte {
		matches++
		return nil
	})))
	if matches == 0 {
		return true
	}
	literals := int64(len(s.replacement))
	references := make(map[string]int64)
	var referenceCount int64
	for _, bounds := range replacementToken.FindAllStringIndex(s.replacement, -1) {
		token := s.replacement[bounds[0]:bounds[1]]
		literals -= int64(len(token))
		if token == "$$" {
			literals++
		} else {
			references[token]++
			referenceCount++
		}
	}
	remaining := limit - unmatched
	if literals > remaining/matches {
		return false
	}
	remaining -= literals * matches
	if referenceCount == 0 || size-unmatched <= remaining/referenceCount {
		return true
	}
	for ref, count := range references {
		// A one-reference replacement cannot exceed the original input.
		// Let regexp resolve the actual numbered/named/optional captures.
		captured := int64(len(s.pattern.ReplaceAll(data, []byte(ref)))) - unmatched
		if captured > remaining/count {
			return false
		}
		remaining -= captured * count
	}
	return true
}

// Fields may contain quoted spaces. Preserve backslashes used in URL regexes.
func tokens(s string) ([]string, error) {
	var list []string
	var b strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			b.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			started = true
		case unicode.IsSpace(r):
			if started {
				list = append(list, b.String())
				b.Reset()
				started = false
			}
		default:
			b.WriteRune(r)
			started = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote")
	}
	if started {
		list = append(list, b.String())
	}
	return list, nil
}

type headerRule struct {
	direction, name, action, value string
	url, search                    *regexp.Regexp
}
type bodyRule struct {
	direction     string
	url           *regexp.Regexp
	substitutions []rewrite
}
type mock struct {
	pattern *regexp.Regexp
	body    []byte
	code    int
	headers http.Header
}
type processing struct {
	headers []headerRule
	bodies  []bodyRule
	mocks   []mock
}

func parseProcessing(cfg settings) (processing, error) {
	var p processing
	for _, line := range cfg.Headers {
		f, err := tokens(line)
		if err != nil || len(f) < 3 {
			return p, errors.New("invalid header rewrite")
		}
		direction := "http-request"
		if f[0] == "http-request" || f[0] == "http-response" {
			direction = f[0]
			f = f[1:]
		}
		if len(f) < 3 {
			return p, errors.New("incomplete header rewrite")
		}
		pattern, err := regexp.Compile(f[0])
		if err != nil {
			return p, err
		}
		name := http.CanonicalHeaderKey(f[2])
		switch name {
		case "Content-Length", "Transfer-Encoding", "Host", "Connection", "Upgrade":
			return p, fmt.Errorf("unsupported header rewrite: %s", name)
		}
		h := headerRule{direction: direction, name: name, url: pattern, action: f[1]}
		switch {
		case h.action == "header-del" && len(f) == 3:
		case (h.action == "header-add" || h.action == "header-replace") && len(f) == 4:
			h.value = f[3]
		case h.action == "header-replace-regex" && len(f) == 5:
			h.search, err = regexp.Compile(f[3])
			if err != nil {
				return p, err
			}
			h.value = f[4]
		default:
			return p, errors.New("invalid header rewrite action or argument count")
		}
		p.headers = append(p.headers, h)
	}
	for _, line := range cfg.Bodies {
		f, err := tokens(line)
		if err != nil || len(f) < 4 || len(f)%2 != 0 || (f[0] != "http-request" && f[0] != "http-response") {
			return p, errors.New("expected a directional regex body rewrite")
		}
		pattern, err := regexp.Compile(f[1])
		if err != nil {
			return p, err
		}
		b := bodyRule{direction: f[0], url: pattern}
		for i := 2; i < len(f); i += 2 {
			sub, err := regexp.Compile("(?m)" + f[i])
			if err != nil {
				return p, err
			}
			b.substitutions = append(b.substitutions, rewrite{pattern: sub, replacement: f[i+1]})
		}
		p.bodies = append(p.bodies, b)
	}
	for _, line := range cfg.Maps {
		f, err := tokens(line)
		if err != nil || len(f) < 2 {
			return p, errors.New("invalid Map Local rule")
		}
		pattern, err := regexp.Compile(f[0])
		if err != nil {
			return p, err
		}
		m := mock{pattern: pattern, code: 200, headers: make(http.Header)}
		opts := map[string]string{}
		for _, field := range f[1:] {
			k, v, ok := strings.Cut(field, "=")
			if !ok {
				return p, errors.New("invalid Map Local option")
			}
			switch k {
			case "data", "data-type", "status-code", "header":
				opts[k] = v
			default:
				return p, fmt.Errorf("unknown Map Local option: %s", k)
			}
		}
		var defaultContentType string
		switch opts["data-type"] {
		case "text":
			m.body = []byte(opts["data"])
			defaultContentType = "text/plain; charset=utf-8"
		case "base64":
			m.body, err = base64.StdEncoding.DecodeString(opts["data"])
			if err != nil {
				return p, err
			}
		case "tiny-gif":
			m.body = tinyGIF
			defaultContentType = "image/gif"
		case "file":
			body, contentType, err := readMapLocalFile(cfg.Directory, opts["data"], 32<<20)
			if err != nil {
				return p, err
			}
			m.body = body
			defaultContentType = contentType
		default:
			return p, errors.New("Map Local supports text, base64, tiny-gif, and file responses")
		}
		if code, ok := opts["status-code"]; ok {
			m.code, err = strconv.Atoi(code)
			if err != nil || m.code < 200 || m.code > 599 {
				return p, errors.New("invalid Map Local status")
			}
		}
		if headers, ok := opts["header"]; ok {
			for _, part := range strings.Split(headers, "|") {
				k, v, ok := strings.Cut(part, ":")
				if !ok {
					return p, errors.New("invalid Map Local header")
				}
				key := strings.TrimSpace(k)
				val := strings.TrimSpace(v)
				if strings.EqualFold(key, "Content-Type") {
					m.headers.Set(key, val)
				} else {
					m.headers.Add(key, val)
				}
			}
		}
		if m.headers.Get("Content-Type") == "" && defaultContentType != "" {
			m.headers.Set("Content-Type", defaultContentType)
		}
		p.mocks = append(p.mocks, m)
	}
	return p, nil
}
func (p processing) applyHeaders(direction, target string, h http.Header) {
	for _, rule := range p.headers {
		if rule.direction != direction || !rule.url.MatchString(target) {
			continue
		}
		switch rule.action {
		case "header-del":
			h.Del(rule.name)
		case "header-add":
			h.Add(rule.name, rule.value)
		case "header-replace":
			if _, ok := h[rule.name]; ok {
				h.Set(rule.name, rule.value)
			}
		case "header-replace-regex":
			for i, v := range h[rule.name] {
				h[rule.name][i] = rule.search.ReplaceAllString(v, rule.value)
			}
		}
	}
}

func readMapLocalFile(baseDir, rawPath string, maxBytes int64) ([]byte, string, error) {
	if rawPath == "" {
		return nil, "", errors.New("Map Local file requires data path")
	}
	target := rawPath
	if !filepath.IsAbs(rawPath) {
		if baseDir == "" {
			return nil, "", errors.New("relative Map Local file requires directory")
		}
		cleanBase := filepath.Clean(baseDir)
		target = filepath.Clean(filepath.Join(cleanBase, rawPath))
		rel, err := filepath.Rel(cleanBase, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, "", errors.New("Map Local file escapes profile directory")
		}
	} else {
		target = filepath.Clean(target)
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, "", errors.New("invalid Map Local file or size")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) > maxBytes {
		return nil, "", errors.New("Map Local file exceeds size limit")
	}
	contentType := mime.TypeByExtension(filepath.Ext(target))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	return data, contentType, nil
}

func contentEncoding(h http.Header) string {
	return strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ",")))
}

func supportedContentEncoding(encoding string) bool {
	switch encoding {
	case "", "identity", "gzip", "deflate", "br", "zstd":
		return true
	}
	return false
}

func newDecompressor(raw []byte, encoding string) (io.ReadCloser, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip":
		return gzip.NewReader(bytes.NewReader(raw))
	case "deflate":
		if r, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			return r, nil
		}
		return flate.NewReader(bytes.NewReader(raw)), nil
	case "br":
		return io.NopCloser(brotli.NewReader(bytes.NewReader(raw))), nil
	case "zstd":
		stream, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(32<<20))
		if err != nil {
			return nil, err
		}
		return stream.IOReadCloser(), nil
	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q", encoding)
	}
}

func decompressPreview(raw []byte, encoding string, maxBytes int) string {
	if len(raw) == 0 {
		return ""
	}
	r, err := newDecompressor(raw, encoding)
	if err != nil {
		return ""
	}
	defer r.Close()
	out, _ := io.ReadAll(io.LimitReader(r, int64(maxBytes)))
	return string(out)
}

type joinedBody struct {
	io.Reader
	io.Closer
}

func (p processing) applyBody(direction, target string, body io.ReadCloser, limit int64) (io.ReadCloser, int64, error) {
	out, length, _, err := p.applyBodyEncoded(direction, target, body, "", limit)
	return out, length, err
}

// A negative replacement length keeps the incoming representation metadata,
// including its coding and digests, even when we buffered the body to inspect it.
func (p processing) applyBodyEncoded(direction, target string, body io.ReadCloser, encoding string, limit int64) (io.ReadCloser, int64, bool, error) {
	var subs []rewrite
	for _, r := range p.bodies {
		if r.direction == direction && r.url.MatchString(target) {
			subs = append(subs, r.substitutions...)
		}
	}
	if len(subs) == 0 {
		return body, -1, false, nil
	}
	enc := strings.ToLower(strings.TrimSpace(encoding))
	if !supportedContentEncoding(enc) {
		return body, -1, false, nil
	}
	if enc == "identity" {
		enc = ""
	}
	if body == nil {
		body = http.NoBody
	}
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		body.Close()
		return nil, -1, false, err
	}
	if int64(len(raw)) > limit {
		if direction == "http-request" {
			body.Close()
			return nil, -1, false, errors.New("request exceeds body rewrite limit")
		}
		return joinedBody{io.MultiReader(bytes.NewReader(raw), body), body}, -1, false, nil
	}
	body.Close()
	data := raw
	decoded := false
	if enc != "" && len(raw) > 0 {
		r, err := newDecompressor(raw, enc)
		if err != nil {
			return nil, -1, false, err
		}
		decompressed, err := io.ReadAll(io.LimitReader(r, limit+1))
		_ = r.Close()
		if enc == "zstd" && (errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrDecoderSizeExceeded)) {
			return io.NopCloser(bytes.NewReader(raw)), -1, false, nil
		}
		if err != nil {
			return nil, -1, false, err
		}
		if int64(len(decompressed)) > limit {
			if direction == "http-request" {
				return nil, -1, false, errors.New("request exceeds body rewrite limit")
			}
			return io.NopCloser(bytes.NewReader(raw)), -1, false, nil
		}
		data = decompressed
		decoded = true
	} else if enc != "" {
		decoded = true
	}
	original := data
	if utf8.Valid(data) {
		for _, sub := range subs {
			if !sub.fitsBodyLimit(data, limit) {
				if direction == "http-request" {
					return nil, -1, false, errors.New("request exceeds body rewrite limit")
				}
				return io.NopCloser(bytes.NewReader(raw)), -1, false, nil
			}
			data = sub.pattern.ReplaceAll(data, []byte(sub.replacement))
		}
	}
	if bytes.Equal(data, original) {
		if len(raw) == 0 {
			return http.NoBody, -1, false, nil
		}
		return io.NopCloser(bytes.NewReader(raw)), -1, false, nil
	}
	if len(data) == 0 {
		return http.NoBody, 0, decoded, nil
	}
	return io.NopCloser(bytes.NewReader(data)), int64(len(data)), decoded, nil
}

func clearBodyDigests(h http.Header) {
	h.Del("Content-MD5")
	h.Del("Digest")
	h.Del("Content-Digest")
	h.Del("Repr-Digest")
}
