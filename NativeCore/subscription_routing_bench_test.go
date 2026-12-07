package main

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

// A large provider feed and a selection near its end exercise the normal
// GLOBAL -> manual group -> policy path without the variability of a dial.
func BenchmarkSubscriptionSelection(b *testing.B) {
	for _, count := range []int{8, 4096} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			proxies := make([]PolicyConfig, count)
			members := make([]string, count)
			for i := range proxies {
				name := fmt.Sprintf("node-%04d", i)
				proxies[i] = PolicyConfig{Name: name, Type: "http", Server: "127.0.0.1", Port: 12345}
				members[i] = name
			}
			last := members[count-1]
			raw, err := json.Marshal(map[string]any{"mixed-port": 16152, "rules": []string{"MATCH,manual"}, "proxies": proxies,
				"proxy-groups": []GroupConfig{{Name: "manual", Type: "select", Proxies: members}}})
			if err != nil {
				b.Fatal(err)
			}
			cfg, err := parseConfig(raw)
			if err != nil {
				b.Fatal(err)
			}
			for _, invalid := range []string{"", "missing", "GLOBAL", "REJECT-DROP"} {
				if cfg.CurrentGroup("GLOBAL", map[string]string{"GLOBAL": invalid}) != "DIRECT" || cfg.CurrentGroup("manual", map[string]string{"manual": invalid}) != members[0] {
					b.Fatal("invalid selection lost its default")
				}
			}
			selected := map[string]string{"GLOBAL": "manual", "manual": last}
			input := RouteInput{Host: "127.0.0.1", Port: 80, Network: "tcp"}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				d, err := cfg.Decide(context.Background(), input, "global", selected)
				if err != nil || d.Leaf != last {
					b.Fatalf("route: %v %v", d, err)
				}
			}
		})
	}
}
