package main

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// The local upstream accepts the same absolute-form request as the core.
func debugHTTPClient(t *testing.T, cfg settings, upstream http.HandlerFunc) *http.Client {
	t.Helper()
	origin := httptest.NewServer(upstream)
	t.Cleanup(origin.Close)
	cfg.Upstream = origin.Listener.Addr().(*net.TCPAddr).Port
	proxy, err := newProxy(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Tr.CloseIdleConnections)
	listener := httptest.NewServer(proxy)
	t.Cleanup(listener.Close)
	address, err := url.Parse(listener.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(address), DisableCompression: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func TestDebugProxyKeepsUnmodifiedRepresentation(t *testing.T) {
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(w, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	wire := compressed.Bytes()
	sum := md5.Sum(wire)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	cfg := settings{Bodies: []string{
		"http-request .*/miss absent new", "http-response .*/miss absent new",
		"http-request .*/undo hello world world hello", "http-response .*/undo hello world world hello",
	}}
	client := debugHTTPClient(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(b, wire) || r.Header.Get("Content-Encoding") != "gzip" || r.Header.Get("Content-MD5") != checksum {
			t.Errorf("upstream received changed request body or metadata on %s", r.URL.Path)
		}
		w.Header().Set("X-Received-Encoding-Preference", r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-MD5", checksum)
		w.Write(wire)
	})
	for _, path := range []string{"/pass", "/miss", "/undo", "/unspecified"} {
		t.Run(path[1:], func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, "http://fixture.test"+path, bytes.NewReader(wire))
			if err != nil {
				t.Fatal(err)
			}
			preference := "deflate, gzip;q=0.5"
			if path == "/unspecified" {
				preference = ""
			} else {
				req.Header.Set("Accept-Encoding", preference)
			}
			req.Header.Set("Content-Encoding", "gzip")
			req.Header.Set("Content-MD5", checksum)
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || !bytes.Equal(got, wire) || res.Header.Get("Content-Encoding") != "gzip" || res.Header.Get("Content-MD5") != checksum {
				t.Error("unchanged response lost encoded bytes or checksum")
			}
			if got := res.Header.Get("X-Received-Encoding-Preference"); got != preference {
				t.Errorf("upstream received Accept-Encoding %q, want %q", got, preference)
			}
		})
	}
}

func TestNegotiatedBrowserCodingCanBeInspected(t *testing.T) {
	for _, encoding := range []string{"br", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			var wire bytes.Buffer
			var writer io.WriteCloser
			if encoding == "br" {
				writer = brotli.NewWriter(&wire)
			} else {
				var err error
				writer, err = zstd.NewWriter(&wire)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := io.WriteString(writer, "hello"); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if got := decompressPreview(wire.Bytes(), encoding, 4); got != "hell" {
				t.Fatalf("preview %q", got)
			}
			cfg := settings{Bodies: []string{"http-response .* hello world"}}
			client := debugHTTPClient(t, cfg, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", encoding)
				w.Write(wire.Bytes())
			})
			req, err := http.NewRequest(http.MethodGet, "http://fixture.test/page", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept-Encoding", encoding)
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || string(got) != "world" || res.Header.Get("Content-Encoding") != "" {
				t.Fatalf("rewritten body %q encoding %q error %v", got, res.Header.Get("Content-Encoding"), err)
			}
		})
	}
}

func TestDebugProxyBodyRewriteAndByteRanges(t *testing.T) {
	const content = "front tail"
	sum := sha256.Sum256([]byte(content))
	digest := "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	cfg := settings{Bodies: []string{"http-request .* front replacement", "http-response .* front replacement"}}
	client := debugHTTPClient(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			got, err := io.ReadAll(r.Body)
			if err != nil || string(got) != "front" || r.Header.Get("Content-Range") != "bytes 0-4/10" {
				t.Errorf("partial upload changed: body %q range %q err %v", got, r.Header.Get("Content-Range"), err)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("ETag", `"original"`)
		w.Header().Set("Repr-Digest", digest)
		w.Header().Set("Accept-Ranges", "bytes")
		if r.Header.Get("Range") == "bytes=0-4" {
			w.Header().Set("Content-Range", "bytes 0-4/10")
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, "front")
			return
		}
		io.WriteString(w, content)
	})
	for _, test := range []struct{ name, method, body string }{
		{"full-download", http.MethodGet, ""},
		{"partial-download", http.MethodGet, ""},
		{"partial-upload", http.MethodPut, "front"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(test.method, "http://fixture.test/file", strings.NewReader(test.body))
			if err != nil {
				t.Fatal(err)
			}
			switch test.name {
			case "partial-download":
				req.Header.Set("Range", "bytes=0-4")
			case "partial-upload":
				req.Header.Set("Content-Range", "bytes 0-4/10")
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			switch test.name {
			case "full-download":
				if res.StatusCode != 200 || string(got) != "replacement tail" || res.Header.Get("ETag") != "" || res.Header.Get("Repr-Digest") != "" || res.Header.Get("Accept-Ranges") != "none" {
					t.Errorf("rewritten full response: %d %q %v", res.StatusCode, got, res.Header)
				}
			case "partial-download":
				if res.StatusCode != 206 || string(got) != "front" || res.Header.Get("Content-Range") != "bytes 0-4/10" || res.Header.Get("ETag") != `"original"` || res.Header.Get("Repr-Digest") != digest {
					t.Errorf("partial response: %d %q %v", res.StatusCode, got, res.Header)
				}
			case "partial-upload":
				if res.StatusCode != 204 {
					t.Errorf("partial upload status %d", res.StatusCode)
				}
			}
		})
	}
}
