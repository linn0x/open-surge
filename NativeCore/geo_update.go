package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

const countryDownloadLimit = 64 << 20

func readCountryPayload(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, countryDownloadLimit+1))
	if len(data) > countryDownloadLimit {
		return nil, errors.New("GeoIP download or expanded archive exceeds 64 MiB")
	}
	return data, err
}

// Read the member as data. Archive paths are never used as filesystem paths.
func decodeCountryDownload(raw []byte) ([]byte, error) {
	if bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		raw, err = readCountryPayload(z)
		if err != nil {
			return nil, err
		}
	}
	t := tar.NewReader(bytes.NewReader(raw))
	h, err := t.Next()
	if err == nil {
		var data []byte
		for ; err == nil; h, err = t.Next() {
			if h.Typeflag != tar.TypeReg || path.Base(h.Name) != "GeoLite2-Country.mmdb" {
				continue
			}
			if data != nil {
				return nil, errors.New("multiple country databases in archive")
			}
			data, err = readCountryPayload(t)
			if err != nil {
				return nil, err
			}
		}
		if !errors.Is(err, io.EOF) {
			return nil, err
		}
		if data == nil {
			return nil, errors.New("GeoLite2-Country.mmdb missing from archive")
		}
		raw = data
	}
	if err := verifyCountryDatabase(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// The host supplies a private staging path and sends the source URL through stdin.
func prepareCountryDownload(source io.Reader, destination string) (string, error) {
	line, err := io.ReadAll(io.LimitReader(source, 16385))
	if err != nil || len(line) > 16384 {
		return "", errors.New("invalid GeoIP URL")
	}
	u, err := url.Parse(strings.TrimSpace(string(line)))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", errors.New("expected an HTTP(S) GeoIP URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", errors.New("invalid GeoIP request")
	}
	client := http.Client{Transport: setTransport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || (via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https") {
			return errors.New("invalid GeoIP redirect")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("GeoIP download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GeoIP download returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > countryDownloadLimit {
		return "", errors.New("GeoIP download exceeds 64 MiB")
	}
	raw, err := readCountryPayload(resp.Body)
	if err != nil {
		return "", err
	}
	data, err := decodeCountryDownload(raw)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		os.Remove(destination)
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}
