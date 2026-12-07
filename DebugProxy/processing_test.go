package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"

	"github.com/elazarl/goproxy"
)

type fixedResponse struct{ *http.Response }

func (f fixedResponse) RoundTrip(*http.Request) (*http.Response, error) { return f.Response, nil }

func TestBodylessCapturePreservesMetadataAndUpgrade(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
	}{
		{http.MethodHead, 200}, {http.MethodGet, 304}, {http.MethodGet, 101},
	} {
		t.Run(fmt.Sprintf("%s-%d", tc.method, tc.status), func(t *testing.T) {
			var events bytes.Buffer
			proxy, err := newProxy(settings{Upstream: 9, Capture: true}, &emitter{writer: json.NewEncoder(&events)})
			if err != nil {
				t.Fatal(err)
			}
			body := http.NoBody
			resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {"text/plain"}, "Content-Length": {"123"}}, Body: body}
			proxy.Tr.RegisterProtocol("http", fixedResponse{resp})
			proxy.OnResponse().DoFunc(func(r *http.Response, _ *goproxy.ProxyCtx) *http.Response {
				if r.Body != body {
					t.Fatal("capturing headers replaced body/upgrade stream")
				}
				if events.Len() == 0 {
					t.Fatal("metadata capture waited for body close")
				}
				return r
			})
			w := httptest.NewRecorder()
			proxy.ServeHTTP(w, httptest.NewRequest(tc.method, "http://example.test/file", nil))
			if tc.method == http.MethodHead && w.Header().Get("Content-Length") != "123" {
				t.Fatal("lost HEAD representation length")
			}
		})
	}
}

func TestMockResponseHeadersArePerRequest(t *testing.T) {
	p, err := parseProcessing(settings{
		Maps:    []string{`.* data-type=text data=welcome "header=X-Order:a|X-Order:b"`},
		Headers: []string{`http-response .* header-replace-regex X-Order "^" x`},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := p.mocks[0].response(&http.Request{})
			defer resp.Body.Close()
			p.applyHeaders("http-response", "example", resp.Header)
			values := resp.Header.Values("X-Order")
			data, err := io.ReadAll(resp.Body)
			if len(values) != 2 || values[0] != "xa" || values[1] != "xb" ||
				string(data) != "welcome" || err != nil || resp.ContentLength != int64(len(data)) {
				t.Errorf("response = %q %q, %v", values, data, err)
			}
		}()
	}
	wg.Wait()
	if p.mocks[0].headers.Get("X-Order") != "a" {
		t.Fatal("template mutated through response")
	}
}

func TestReplacementLengthMatchesRegexp(t *testing.T) {
	for _, pattern := range []string{`(?m)^`, `\b`, `a*`, `(?P<left>a)?(?P<left>b)?`, `(λ+)`, `c`} {
		for _, replacement := range []string{"", "x", "$$", "$0$0", "$left!${2}$1", "$missing", "$1suffix", "${1}λ$$$$$", "${x$${1}"} {
			s := rewrite{pattern: regexp.MustCompile(pattern), replacement: replacement}
			for _, data := range [][]byte{nil, []byte("ab\nλλλλa")} {
				expected := int64(len(s.pattern.ReplaceAll(data, []byte(replacement))))
				for limit := int64(len(data)); limit <= expected+1; limit++ {
					if got := s.fitsBodyLimit(data, limit); got != (expected <= limit) {
						t.Fatalf("%q %q %q limit %d, length %d, fits %t", pattern, replacement, data, limit, expected, got)
					}
				}
			}
		}
	}
}

func TestOversizeIntermediatePreservesWireResponse(t *testing.T) {
	var wire bytes.Buffer
	w := gzip.NewWriter(&wire)
	if _, err := w.Write(bytes.Repeat([]byte("a"), 64)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, direction := range []string{"http-request", "http-response"} {
		p, err := parseProcessing(settings{Bodies: []string{direction + " .* (a) $1$1 aa a"}})
		if err != nil {
			t.Fatal(err)
		}
		result, n, decoded, err := p.applyBodyEncoded(direction, "example", io.NopCloser(bytes.NewReader(wire.Bytes())), "gzip", 64)
		if direction == "http-request" {
			if err == nil || result != nil {
				t.Fatal("accepted oversized request rewrite")
			}
			continue
		}
		if err != nil || decoded || n != -1 {
			t.Fatalf("response fallback: %d %t %v", n, decoded, err)
		}
		defer result.Close()
		payload, err := io.ReadAll(result)
		if err != nil || !bytes.Equal(payload, wire.Bytes()) {
			t.Fatal("wire response changed")
		}
	}
}

func TestQuotedEmptyReplacement(t *testing.T) {
	p, err := parseProcessing(settings{Bodies: []string{`http-response .* ' remove' ""`}})
	if err != nil {
		t.Fatal(err)
	}
	out, length, err := p.applyBody("http-response", "url", io.NopCloser(bytes.NewBufferString("keep remove")), 32)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	body, err := io.ReadAll(out)
	if err != nil || length != 4 || string(body) != "keep" {
		t.Fatalf("got body %q, length %d, err %v", body, length, err)
	}
}
