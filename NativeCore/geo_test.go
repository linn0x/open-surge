package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The two synthetic MMDB fixtures give the IPv4 documentation ranges distinct
// countries/ASNs and put the IPv6 documentation subnet in a third network.
func TestGeoRulesResolveAndPinAddress(t *testing.T) {
	dir, err := filepath.Abs("testdata/geoip")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host, match string
		rules             []string
		sets              map[string][]string
		index             int
	}{
		{"country-v4", "192.0.2.42", "192.0.2.42", []string{"GEOIP,jp,DIRECT", "GEOIP,us,REJECT,no-resolve"}, nil, 1},
		{"asn-v6", "2001:db8:1::3", "2001:db8:1::3", []string{"IP-ASN,as4200000123,REJECT,no-resolve"}, nil, 0},
		{"nested", "198.51.100.19", "198.51.100.19", []string{"AND,((GEOIP,JP),(IP-ASN,AS64513)),REJECT"}, nil, 0},
		{"set", "2001:db8:1::99", "2001:db8:1::99", []string{"RULE-SET,outer,REJECT"}, map[string][]string{"outer": {"RULE-SET,inner"}, "inner": {"GEOIP,US", "IP-ASN,4200000123"}}, 0},
		{"skip-unresolved", "dual.test", "dual.test", []string{"GEOIP,US,REJECT,no-resolve", "RULE-SET,outer,REJECT,no-resolve"}, map[string][]string{"outer": {"IP-ASN,64512"}}, 2},
		{"prefer-first-v4", "dual.test", "192.0.2.5", []string{"GEOIP,DE,REJECT", "IP-ASN,64513,REJECT", "GEOIP,US,REJECT"}, nil, 2},
		{"v6-fallback", "v6.test", "2001:db8:1::11", []string{"GEOIP,DE,REJECT"}, nil, 0},
		{"unknown-address", "203.0.113.5", "203.0.113.5", []string{"GEOIP,US,REJECT", "IP-ASN,64512,REJECT"}, nil, 2},
		{"private", "10.1.2.3", "10.1.2.3", []string{"GEOIP,private,REJECT"}, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := routingFixture(t, map[string]any{
				"profile-directory": dir, "geoip-country-database": "Country.mmdb", "geoip-asn-database": "ASN.mmdb",
				"rules": append(tc.rules, "MATCH,DIRECT"), "rule-sets": tc.sets,
				"hosts": map[string]string{"dual.test": "2001:db8:1::10, 192.0.2.5, 198.51.100.15", "v6.test": "2001:db8:1::11"},
			})
			d, err := c.Decide(context.Background(), RouteInput{Host: tc.host, Port: 443}, "rule", nil)
			if err != nil || d.RuleIndex != tc.index || d.Address != net.JoinHostPort(tc.match, "443") {
				t.Fatalf("got %+v, %v", d, err)
			}
		})
	}
}

func TestCountryDatabaseReloadKeepsPreviousGeneration(t *testing.T) {
	dir := t.TempDir()
	src, err := os.ReadFile("testdata/geoip/Country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "geo.mmdb")
	if err = os.WriteFile(name, src, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "list"), []byte("GEOIP,JP\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"profile-directory": dir, "geoip-country-database": "geo.mmdb", "rules": []string{"RULE-SET,list,REJECT,no-resolve", "MATCH,DIRECT"}}
	before := routingFixture(t, settings)
	runtime, err := newRuntime(before, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	requireSetMatch(t, before, "198.51.100.42", 0)
	next := bytes.Replace(src, []byte("JP"), []byte("GB"), 1)
	if bytes.Equal(src, next) {
		t.Fatal("fixture has no JP record")
	}
	if err = os.WriteFile(name, next, 0600); err != nil {
		t.Fatal(err)
	}
	candidate := routingFixture(t, settings)
	if err := runtime.reload(candidate); err != nil {
		t.Fatal(err)
	}
	after, _, _ := runtime.snapshot()
	requireSetMatch(t, after, "198.51.100.42", 1)
	requireSetMatch(t, before, "198.51.100.42", 0)
	if err = os.WriteFile(name, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = parseConfig(encoded); err == nil || !strings.Contains(err.Error(), "geo.mmdb") {
		t.Errorf("invalid reload error %v", err)
	}
	requireSetMatch(t, after, "198.51.100.42", 1)
}

func TestGeoMissingDatabaseStopsRuleSetRefresh(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "local.list")
	if err := os.WriteFile(list, []byte("DOMAIN,old.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := routingFixture(t, map[string]any{"profile-directory": dir, "geoip-asn-database": "absent.mmdb", "rules": []string{"RULE-SET,local.list,REJECT", "MATCH,DIRECT"}})
	resource := c.resources[list]
	if err := os.WriteFile(list, []byte("AND,((IP-ASN,64512),(DEST-PORT,443))\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := resource.loadLocal(list); err == nil || !strings.Contains(err.Error(), "absent.mmdb") {
		t.Errorf("missing ASN error: %v", err)
	}
	c.publishRules(resource)
	requireSetMatch(t, c, "old.test", 0)
}

func TestGeoDatabaseTypesAndASNNumbers(t *testing.T) {
	for _, kind := range []string{"Country", "ASN"} {
		data, err := os.ReadFile("testdata/geoip/" + kind + ".mmdb")
		if err != nil {
			t.Fatal(err)
		}
		err = verifyCountryDatabase(data)
		if (err == nil) != (kind == "Country") {
			t.Errorf("%s as country database: %v", kind, err)
		}
	}
	for _, value := range []string{"0", "AS", "-1", "AS1.42", "4294967296"} {
		if _, err := compileRule("IP-ASN," + value + ",REJECT"); err == nil {
			t.Errorf("accepted invalid ASN %q", value)
		}
	}
}
