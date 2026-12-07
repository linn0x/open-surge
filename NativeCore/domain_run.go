package main

import "strings"

// A run contains only predicates without side effects or DNS lookups. An index
// identifies the first rule in profile order, including duplicates and overlaps.
type domainRun struct {
	end           int // exclusive, and the result when the host misses the entire run
	exact, suffix map[string]int
}

func indexDomainRuns(rules []routeRule) map[int]*domainRun {
	var runs map[int]*domainRun
	for start := 0; start < len(rules); {
		end := start
		for end < len(rules) && !rules[end].extended && (rules[end].kind == "DOMAIN" || rules[end].kind == "DOMAIN-SUFFIX") {
			end++
		}
		if end-start >= 16 {
			run := &domainRun{end: end, exact: make(map[string]int), suffix: make(map[string]int)}
			// Leave the leading rule on the normal fast path.
			for i := start + 1; i < end; i++ {
				r := &rules[i]
				table, key := run.exact, r.value
				if r.kind == "DOMAIN-SUFFIX" {
					table, key = run.suffix, strings.TrimPrefix(key, ".")
				}
				key = normalizedHost(key)
				if _, exists := table[key]; !exists {
					table[key] = i
				}
			}
			if runs == nil {
				runs = make(map[int]*domainRun)
			}
			runs[start+1] = run
		}
		// The first non-domain rule terminates this run.
		start = end + 1
	}
	return runs
}

func (r *domainRun) firstMatch(host string) int {
	best := r.end
	if i, ok := r.exact[host]; ok {
		best = i
	}
	for {
		if i, ok := r.suffix[host]; ok && i < best {
			best = i
		}
		_, tail, found := strings.Cut(host, ".")
		if !found {
			return best
		}
		host = tail
	}
}
