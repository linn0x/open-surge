package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFinalDNSFailedRoutesOnlyUnavailableDestinations(t *testing.T) {
	dir, err := filepath.Abs("testdata/geoip")
	if err != nil {
		t.Fatal(err)
	}
	in := RouteInput{Host: "unresolved.invalid", Port: 443}
	target := net.JoinHostPort(in.Host, "443")
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect || req.Host != target {
			http.Error(w, "unexpected tunnel destination", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	address := proxy.Listener.Addr().(*net.TCPAddr)
	for _, predicate := range []string{"GEOIP,UNKNOWN", "IP-ASN,UNKNOWN", "RULE-SET,nets"} {
		t.Run(predicate, func(t *testing.T) {
			for _, tc := range []struct {
				ruleFlag, finalFlag string
				index               int
			}{
				{"", "", -1},
				{"", ",dns-failed", 2},
				{",no-resolve", ",dns-failed", 1},
			} {
				c := routingFixture(t, map[string]any{
					"profile-directory": dir, "geoip-country-database": "Country.mmdb", "geoip-asn-database": "ASN.mmdb",
					"rule-sets": map[string][]string{"nets": {"IP-CIDR,192.0.2.0/24"}},
					"proxies":   []PolicyConfig{{Name: "peer", Type: "http", Server: address.IP.String(), Port: address.Port}},
					"rules":     []string{predicate + ",REJECT" + tc.ruleFlag, "DOMAIN," + in.Host + ",REJECT", "MATCH,peer" + tc.finalFlag},
				})
				// With no upstreams, DNS reports that the name has no addresses.
				c.resolvers = nil
				ctx := context.Background()
				d, err := c.Decide(ctx, in, "rule", nil)
				if (err != nil) != (tc.index == -1) || d.RuleIndex != tc.index {
					t.Fatalf("%+v: decision %+v, %v", tc, d, err)
				}
				if tc.index == 2 {
					if d.Address != target || d.Rule != "Match" || d.Leaf != "peer" {
						t.Fatalf("unexpected fallback: %+v", d)
					}
					conn, err := c.Dial(ctx, "tcp", d.Address, d.Leaf)
					if err != nil {
						t.Fatalf("proxy did not receive unresolved destination: %v", err)
					}
					conn.Close()
					cancelled, cancel := context.WithCancel(ctx)
					cancel()
					if d, err = c.Decide(cancelled, in, "rule", nil); err == nil || d.RuleIndex != -1 {
						t.Fatalf("cancelled request selected a policy: %+v, %v", d, err)
					}
				}
			}
		})
	}
}

func TestFinalDNSFailedPreservesDatabaseErrors(t *testing.T) {
	country, err := filepath.Abs("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	c := routingFixture(t, map[string]any{
		"geoip-country-database": country,
		"rules":                  []string{"GEOIP,US,REJECT", "MATCH,REJECT-DROP,dns-failed"},
	})
	// Use a failing reader after rule preparation to model a lookup failure.
	c.geo.Store(&geoDatabases{country: localGeoReader(t.TempDir(), "missing.mmdb", "Country", false)})
	d, err := c.Decide(context.Background(), RouteInput{Host: "203.0.113.5", Port: 443}, "rule", nil)
	if !errors.Is(err, os.ErrNotExist) || d.RuleIndex != -1 {
		t.Fatalf("database error changed: %+v, %v", d, err)
	}
}
