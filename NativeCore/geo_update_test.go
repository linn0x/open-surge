package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func gzipCountryFixture(t *testing.T, body []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

type countryArchiveFile struct {
	path string
	body []byte
}

func countryArchive(t *testing.T, members ...countryArchiveFile) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, member := range members {
		h := &tar.Header{Name: member.path, Mode: 0600, Typeflag: tar.TypeReg, Size: int64(len(member.body))}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(member.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestCountryDownloadFormats(t *testing.T) {
	body, err := os.ReadFile("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	archive := countryArchive(t, countryArchiveFile{"release/LICENSE.txt", []byte("fixture")},
		countryArchiveFile{"release/GeoLite2-Country.mmdb", body})
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"mmdb", body}, {"mmdb.gz", gzipCountryFixture(t, body)}, {"tar.gz", gzipCountryFixture(t, archive)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest" {
					http.Redirect(w, r, "/database", http.StatusFound)
					return
				}
				_, _ = w.Write(tc.wire)
			}))
			defer server.Close()
			destination := filepath.Join(t.TempDir(), "staged.mmdb")
			hash, err := prepareCountryDownload(strings.NewReader(server.URL+"/latest\n"), destination)
			if err != nil {
				t.Fatal(err)
			}
			if hash != fmt.Sprintf("%x", sha256.Sum256(body)) {
				t.Errorf("returned digest %s", hash)
			}
			got, err := os.ReadFile(destination)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("staged bytes differ: %v", err)
			}
			fi, err := os.Stat(destination)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0600 {
				t.Errorf("staged permissions %v", fi.Mode().Perm())
			}
		})
	}
}

func TestCountryDownloadRejectsUnusablePayloads(t *testing.T) {
	country, err := os.ReadFile("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	asn, err := os.ReadFile("testdata/geoip/ASN.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzipCountryFixture(t, country)
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"asn-instead-of-country", asn},
		{"maintenance-page", []byte("Scheduled maintenance")},
		{"damaged-gzip", compressed[:len(compressed)-5]},
		{"missing-country-member", countryArchive(t, countryArchiveFile{"release/GeoLite2-ASN.mmdb", asn})},
		{"duplicate-country-members", countryArchive(t, countryArchiveFile{"a/GeoLite2-Country.mmdb", country}, countryArchiveFile{"b/GeoLite2-Country.mmdb", country})},
		{"wrong-database-in-country-member", gzipCountryFixture(t, countryArchive(t, countryArchiveFile{"GeoLite2-Country.mmdb", asn}))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeCountryDownload(tc.payload); err == nil || got != nil {
				t.Fatalf("unusable database accepted (len %d, err %v)", len(got), err)
			}
		})
	}
}

func TestCountryDownloadFailurePreservesPreviousFile(t *testing.T) {
	country, err := os.ReadFile("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	// Use a valid existing database with different contents. Its checksum would
	// change if a download replaced it instead of creating a fresh stage.
	previous := bytes.Replace(country, []byte("JP"), []byte("GB"), 1)
	if bytes.Equal(country, previous) {
		t.Fatal("expected JP fixture")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/valid":
			_, _ = w.Write(country)
		case "/wrong":
			_, _ = w.Write([]byte("maintenance"))
		case "/oversize":
			w.Header().Set("Content-Length", strconv.Itoa(countryDownloadLimit+1))
		default:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	directory := t.TempDir()
	destination := filepath.Join(directory, "previous.mmdb")
	if err := os.WriteFile(destination, previous, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/valid", "/wrong", "/oversize", "/failed"} {
		t.Run(path[1:], func(t *testing.T) {
			if hash, err := prepareCountryDownload(strings.NewReader(server.URL+path), destination); err == nil || hash != "" {
				t.Fatalf("unexpected download success, %q %v", hash, err)
			}
			if path != "/valid" {
				stage := filepath.Join(directory, "stage.mmdb")
				if _, err := prepareCountryDownload(strings.NewReader(server.URL+path), stage); err == nil {
					t.Fatal("error response produced stage")
				}
				if _, err := os.Stat(stage); !os.IsNotExist(err) {
					t.Fatalf("unexpected stage state: %v", err)
				}
			}
			got, err := os.ReadFile(destination)
			if err != nil || !bytes.Equal(got, previous) {
				t.Fatalf("previous database changed: %v", err)
			}
		})
	}
}

func TestCountryDownloadChecksAllRegionRecords(t *testing.T) {
	data, err := os.ReadFile("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	invalid := bytes.ReplaceAll(data, []byte("JP"), []byte("J!"))
	if bytes.Equal(invalid, data) {
		t.Fatal("fixture has no JP record")
	}
	if err := verifyCountryDatabase(invalid); err == nil {
		t.Fatal("accepted a database containing a malformed region code")
	}
}
