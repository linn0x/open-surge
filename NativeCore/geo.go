package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/oschwald/maxminddb-golang/v2"
)

// A configuration generation opens each required database once. Read into
// owned memory: replacing or editing a profile's local file must not change
// an in-flight decision or invalidate a reader held by the previous generation.
type geoDatabases struct {
	countryPath  string
	country, asn func() (*maxminddb.Reader, error)
}

func localGeoReader(directory, configured, kind string, verify bool) func() (*maxminddb.Reader, error) {
	return sync.OnceValues(func() (*maxminddb.Reader, error) {
		path := configured
		if path == "" {
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			path = filepath.Join(filepath.Dir(exe), "..", "Resources", "GeoIP", kind+".mmdb")
		} else if !filepath.IsAbs(path) {
			if directory == "" {
				return nil, fmt.Errorf("relative %s database %q needs a profile directory", kind, path)
			}
			path = filepath.Join(directory, path)
		}
		// Reject special files without blocking on a named pipe before Stat.
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("%s database: %w", kind, err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 512<<20 {
			return nil, fmt.Errorf("invalid %s database file or size: %s", kind, path)
		}
		data := make([]byte, int(info.Size()))
		if _, err := io.ReadFull(file, data); err != nil {
			return nil, fmt.Errorf("read %s database %s: %w", kind, path, err)
		}
		reader, err := openGeoDatabase(data, kind, verify)
		if err != nil {
			return nil, fmt.Errorf("%s database %s: %w", kind, path, err)
		}
		return reader, nil
	})
}

// Loading and verifying a replacement can take seconds. Only publish it if the
// profile revision that requested the update is still current after validation.
func (r *Runtime) updateCountryDatabase(w http.ResponseWriter, req *http.Request) {
	var b struct {
		Path     string
		Revision uint64
	}
	if err := readBody(w, req, &b); err != nil {
		bad(w, err)
		return
	}
	if !filepath.IsAbs(b.Path) || b.Revision == 0 {
		bad(w, errors.New("expected an absolute country database path and a positive configuration revision"))
		return
	}
	r.mu.RLock()
	current := r.configRevision == b.Revision && !r.closed
	r.mu.RUnlock()
	if !current {
		reply(w, http.StatusConflict, object{"message": "configuration changed during the country database update"})
		return
	}
	country := localGeoReader("", b.Path, "Country", true)
	if _, err := country(); err != nil {
		bad(w, err)
		return
	}
	r.mu.Lock()
	if r.configRevision != b.Revision || r.closed {
		r.mu.Unlock()
		reply(w, http.StatusConflict, object{"message": "configuration changed during the country database update"})
		return
	}
	if req.Context().Err() != nil {
		r.mu.Unlock()
		return
	}
	r.config.geo.Store(&geoDatabases{countryPath: b.Path, country: country, asn: r.config.geo.Load().asn})
	r.configRevision++
	revision := r.configRevision
	r.mu.Unlock()
	reply(w, http.StatusOK, object{"revision": revision})
}

func openGeoDatabase(data []byte, kind string, verify bool) (*maxminddb.Reader, error) {
	db, err := maxminddb.OpenBytes(data)
	if err != nil {
		return nil, err
	}
	if verify {
		if err := db.Verify(); err != nil {
			return nil, err
		}
	}
	// Custom MaxMind-compatible databases may choose their own product name.
	// Check the actual record schema rather than matching a vendor's name.
	var seen map[uintptr]bool
	if verify {
		seen = make(map[uintptr]bool)
	}
	found := false
	for record := range db.Networks() {
		if err := record.Err(); err != nil {
			return nil, err
		}
		// Many network prefixes point to the same data record in a country database.
		if verify {
			if seen[record.Offset()] {
				continue
			}
			seen[record.Offset()] = true
		}
		switch kind {
		case "Country":
			var code string
			if err := record.DecodePath(&code, "country", "iso_code"); err != nil {
				return nil, err
			}
			if code != "" {
				if len(code) != 2 || !asciiLetter(code[0]) || !asciiLetter(code[1]) {
					return nil, fmt.Errorf("invalid country code %q", code)
				}
				found = true
			}
		case "ASN":
			var number uint32
			if err := record.DecodePath(&number, "autonomous_system_number"); err != nil {
				return nil, err
			}
			found = found || number != 0
		}
		if found && !verify {
			break
		}
	}
	if found {
		return db, nil
	}
	return nil, fmt.Errorf("%s contains no %s records", db.Metadata.DatabaseType, kind)
}

func asciiLetter(b byte) bool { return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' }

// Downloads are verified before a cache file becomes visible. Ordinary routing
// accepts the bundled, prevalidated data or the operator's local database.
func verifyCountryDatabase(data []byte) error {
	_, err := openGeoDatabase(data, "Country", true)
	return err
}

// Called while preparing a rule, before publication. A refresh that introduces
// a missing data source is rejected along with the candidate rule set.
func (g *geoDatabases) prepare(rule routeRule) error {
	switch rule.kind {
	case "GEOIP":
		if rule.normalized != "LAN" && rule.normalized != "PRIVATE" {
			_, err := g.country()
			return err
		}
	case "IP-ASN":
		_, err := g.asn()
		return err
	}
	for _, child := range rule.children {
		if err := g.prepare(child); err != nil {
			return err
		}
	}
	return nil
}

// Surge uses the first IPv4 DNS answer for GeoIP/ASN, falling back to the
// first IPv6 answer only when there is no IPv4 answer.
func geoAddress(addresses []netip.Addr) netip.Addr {
	var v6 netip.Addr
	for _, addr := range addresses {
		addr = addr.Unmap()
		if addr.Is4() {
			return addr
		}
		if !v6.IsValid() && addr.Is6() {
			v6 = addr
		}
	}
	return v6
}

// A decision resolves its destination once. Memoizing both positive and missing
// records keeps large lists of ASNs/countries to one MMDB lookup per kind.
type geoMatch struct {
	country              string
	asn                  uint32
	haveCountry, haveASN bool
}

func (g *geoDatabases) matches(rule routeRule, ip netip.Addr, result *geoMatch) (bool, error) {
	if !ip.IsValid() {
		return false, nil
	}
	if rule.kind == "GEOIP" {
		if !result.haveCountry {
			reader, err := g.country()
			if err != nil {
				return false, err
			}
			var code string
			if err = reader.Lookup(ip).DecodePath(&code, "country", "iso_code"); err != nil {
				return false, err
			}
			result.country = code
			result.haveCountry = true
		}
		if rule.normalized == "UNKNOWN" {
			return result.country == "", nil
		}
		return strings.EqualFold(rule.normalized, result.country), nil
	}
	if !result.haveASN {
		reader, err := g.asn()
		if err != nil {
			return false, err
		}
		var number uint32
		if err = reader.Lookup(ip).DecodePath(&number, "autonomous_system_number"); err != nil {
			return false, err
		}
		result.asn = number
		result.haveASN = true
	}
	return rule.asn == result.asn, nil
}
