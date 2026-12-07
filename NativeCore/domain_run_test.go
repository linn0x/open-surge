package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func domainRunConfig(t testing.TB, rules []string) *CoreConfig {
	t.Helper()
	raw, err := json.Marshal(object{"mixed-port": 16152, "rules": rules})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func benchmarkDomainRules(n int) []string {
	rules := make([]string, 0, n+1)
	for i := 0; i < n; i++ {
		kind := "DOMAIN"
		if i%2 != 0 {
			kind = "DOMAIN-SUFFIX"
		}
		rules = append(rules, fmt.Sprintf("%s,d%d.example.test,DIRECT", kind, i))
	}
	return append(rules, "MATCH,REJECT")
}
func BenchmarkDomainRuleDecision(b *testing.B) {
	for _, size := range []int{8, 10000} {
		cfg := domainRunConfig(b, benchmarkDomainRules(size))
		for _, q := range []struct {
			label, host string
			index       int
		}{
			{"first", "d0.example.test", 0},
			{"last", fmt.Sprintf("www.d%d.example.test", size-1), size - 1},
			{"miss", "none.example.test", size},
		} {
			b.Run(fmt.Sprintf("%d/%s", size, q.label), func(b *testing.B) {
				in := RouteInput{Host: q.host, Port: 443, Network: "tcp"}
				b.ReportAllocs()
				for b.Loop() {
					d, err := cfg.Decide(context.Background(), in, "rule", nil)
					if err != nil || d.RuleIndex != q.index {
						b.Fatalf("%+v %v", d, err)
					}
				}
			})
		}
	}
}

func TestDomainRunMatchesLinearOrder(t *testing.T) {
	rules := benchmarkDomainRules(40)
	rules = rules[:len(rules)-1]
	// Earlier suffix wins over later exact, and vice versa in the second run.
	rules[1] = "DOMAIN-SUFFIX,.Case.example.,REJECT"
	rules[2] = "DOMAIN,EXACT.case.example,DIRECT"
	rules[3] = "DOMAIN-SUFFIX,case.example,DIRECT"
	rules[4] = "DOMAIN,exact.case.example,REJECT"
	rules[5] = "DOMAIN-SUFFIX,sUb.case.example,DIRECT"
	rules = append(rules, "DST-PORT,8443,REJECT")
	next := benchmarkDomainRules(40)
	next[2] = "DOMAIN,sub.other.test,REJECT"
	next[3] = "DOMAIN-SUFFIX,other.test,DIRECT"
	rules = append(rules, next...)
	cfg := domainRunConfig(t, rules)
	linear := domainRunConfig(t, rules)
	linear.domainRuns = nil
	if len(cfg.domainRuns) != 2 {
		t.Fatalf("expected two independent indices, got %d", len(cfg.domainRuns))
	}
	names := []string{"EXACT.case.example.", "deep.sub.case.example", "case.example", "notsubcase.example", "sub.other.test", "www.other.test", "example..", "."}
	for i := 0; i < 40; i++ {
		names = append(names, fmt.Sprintf("d%d.example.test", i), fmt.Sprintf("sub.d%d.example.test", i))
	}
	for _, name := range names {
		for _, port := range []int{443, 8443} {
			in := RouteInput{Host: name, Port: port, Network: "tcp"}
			got, err := cfg.Decide(context.Background(), in, "rule", nil)
			want, baseErr := linear.Decide(context.Background(), in, "rule", nil)
			if err != nil || baseErr != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("%+v: got %+v (%v), linear %+v (%v)", in, got, err, want, baseErr)
			}
		}
	}
}
