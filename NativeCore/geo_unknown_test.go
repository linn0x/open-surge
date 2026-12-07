package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
)

func TestGeoUnknownRequiresAnAddressAndAnEmptyDatabaseResult(t *testing.T) {
	dir, err := filepath.Abs("testdata/geoip")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"GEOIP", "IP-ASN"} {
		t.Run(kind, func(t *testing.T) {
			// First test the policy-less predicate in a set without triggering
			// DNS. The next rule may resolve a domain, and pins a matching IP.
			c := routingFixture(t, map[string]any{
				"profile-directory": dir, "geoip-country-database": "Country.mmdb", "geoip-asn-database": "ASN.mmdb",
				"rule-sets": map[string][]string{"unknowns": {kind + ",UnKnOwN"}},
				"rules":     []string{"RULE-SET,unknowns,REJECT,no-resolve", kind + ",unknown,REJECT", "MATCH,DIRECT"},
				"hosts":     map[string]string{"missing-record.test": "203.0.113.5", "known.test": "192.0.2.42"},
			})
			for _, tc := range []struct {
				host, destination string
				index             int
			}{
				{"203.0.113.5", "203.0.113.5", 0},
				{"2001:db8:ffff::5", "2001:db8:ffff::5", 0},
				{"192.0.2.42", "192.0.2.42", 2},
				{"2001:db8:1::5", "2001:db8:1::5", 2},
				{"missing-record.test", "203.0.113.5", 1},
				{"known.test", "known.test", 2},
			} {
				d, err := c.Decide(context.Background(), RouteInput{Host: tc.host, Port: 443}, "rule", nil)
				if err != nil || d.RuleIndex != tc.index || d.Address != net.JoinHostPort(tc.destination, "443") {
					t.Errorf("%s: got %+v, %v", tc.host, d, err)
				}
			}
			c.resolvers = []*net.Resolver{{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("fixture DNS unavailable")
			}}}
			d, err := c.Decide(context.Background(), RouteInput{Host: "unresolved.invalid.", Port: 443}, "rule", nil)
			if err == nil || d.RuleIndex != -1 {
				t.Fatalf("unresolved destination unexpectedly routed: %+v, %v", d, err)
			}
		})
	}
}
