package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
)

// Keep the encoded entity in the response. Callers that return no replacement
// body, or exceed either size bound, pass the original wire bytes through.
func scriptResponseBody(res *http.Response, limit int64) (string, bool, error) {
	encoding := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Encoding")))
	switch encoding {
	case "", "identity", "gzip", "deflate", "br":
	default:
		return "", false, nil
	}
	value, body, ok, err := readScriptBody(res.Body, limit)
	res.Body = body
	if err != nil || !ok || encoding == "" || encoding == "identity" {
		return value, ok, err
	}
	raw := strings.NewReader(value)
	var decoded io.Reader
	switch encoding {
	case "gzip":
		stream, e := gzip.NewReader(raw)
		if e != nil {
			return "", false, e
		}
		defer stream.Close()
		decoded = stream
	case "deflate":
		stream, e := zlib.NewReader(raw)
		if e != nil {
			return "", false, e
		}
		defer stream.Close()
		decoded = stream
	case "br":
		decoded = brotli.NewReader(raw)
	}
	var output bytes.Buffer
	if _, err = io.Copy(&output, io.LimitReader(decoded, limit+1)); err != nil {
		return "", false, err
	}
	if int64(output.Len()) > limit {
		return "", false, nil
	}
	return output.String(), true, nil
}
