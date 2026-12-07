package main

import (
	"context"
	"testing"
)

func TestEnhancedHostnameAndSNIKeepOriginalDestination(t *testing.T) {
	cfg := routingFixture(t, object{
		"rules":     []string{"DOMAIN,other.example,REJECT", "RULE-SET,OpenAI,DIRECT", "RULE-SET,OpenAI,DIRECT,extended-matching", "IP-CIDR,192.0.2.0/24,REJECT,no-resolve", "MATCH,DIRECT"},
		"rule-sets": map[string][]string{"OpenAI": {"DOMAIN-SUFFIX,chatgpt.com"}},
	})
	rt, err := newRuntime(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if !rt.needsRouteSNI() {
		t.Fatal("extended rule set did not enable SNI matching")
	}
	const ip = "192.0.2.7"
	for _, tc := range []struct {
		name, sni, wantHost string
		index               int
	}{
		{"chatgpt.com", "", "chatgpt.com", 1},
		{"other.example", "", "other.example", 0},
		{"", "cdn.chatgpt.com", ip, 2},
		{"", "other.example", ip, 3},
		{"neither.example", "", "neither.example", 3},
		{"", "", ip, 3},
	} {
		ctx := withRouteSNI(withRouteHostname(context.Background(), tc.name), tc.sni)
		p, err := rt.planDial(ctx, "tcp", ip+":443", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p.done()
		record := p.flow.snapshot("", p.flow.started).object()["metadata"].(object)
		if p.decision.Address != ip+":443" || p.decision.RuleIndex != tc.index || p.host != tc.wantHost || record["host"] != tc.wantHost || record["destinationIP"] != ip {
			t.Fatalf("%+v: got decision %+v and metadata %+v", tc, p.decision, record)
		}
		if sni, _ := record["sni"].(string); sni != tc.sni {
			t.Errorf("history SNI %q, want %q", sni, tc.sni)
		}
	}
}

func TestEnhancedExtendedMatchKeepsRuleOrderAndScope(t *testing.T) {
	rules := benchmarkDomainRules(50)
	rules[20] = "DOMAIN,marked.test,DIRECT,extended-matching"
	rules[35] = "DOMAIN,plain.test,DIRECT"
	cfg := domainRunConfig(t, rules)
	sets := routingFixture(t, object{
		"rules":     []string{"RULE-SET,outer,DIRECT", "DOMAIN,plain.test,DIRECT", "MATCH,REJECT"},
		"rule-sets": map[string][]string{"outer": {"RULE-SET,inner"}, "inner": {"DOMAIN,marked.test,extended-matching", "DOMAIN,plain.test"}},
	})
	for _, tc := range []struct {
		cfg   *CoreConfig
		sni   string
		index int
	}{
		{cfg, "marked.test", 20}, {cfg, "plain.test", 50},
		{sets, "marked.test", 0}, {sets, "plain.test", 2},
	} {
		in := RouteInput{Host: "2001:db8::1", Port: 443, SNI: tc.sni}
		d, err := tc.cfg.Decide(context.Background(), in, "rule", nil)
		if err != nil || d.Address != "[2001:db8::1]:443" || d.RuleIndex != tc.index || !tc.cfg.published.Load().needsSNI {
			t.Fatalf("%s: decision %+v, %v", tc.sni, d, err)
		}
	}
}
