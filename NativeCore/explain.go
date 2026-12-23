package main

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type previewKey struct{}

// Share the alias boundary with live traffic. SNI never upgrades an unauthenticated flow.
func (r *Runtime) restoreDestination(in *RouteInput, enhanced bool) (string, error) {
	alias, err := netip.ParseAddr(in.Host)
	if err != nil {
		return "domain", nil
	}
	if isVirtualIP(alias) {
		target, found := r.virtualDNS.restore(alias)
		if found && enhanced {
			in.Host, in.Hostname = target.ip.String(), target.name
			return "virtual-dns", nil
		}
		if found || r.virtualDNS.reserved(alias) {
			return "", fmt.Errorf("unavailable enhanced DNS address %s", alias)
		}
	}
	if in.Hostname != "" {
		return "system", nil
	}
	return "ip", nil
}

type routeQuery struct {
	Host, Network, Process, SNI, Hostname, SigningID string
	Port                                             int
}

func (r *Runtime) explain(ctx context.Context, q routeQuery) (object, error) {
	if q.Network == "" {
		q.Network = "tcp"
	}
	if q.Port == 0 {
		q.Port = 443
	}
	if q.Port < 1 || q.Port > 65535 {
		return nil, fmt.Errorf("invalid port")
	}
	if q.Network != "tcp" && q.Network != "udp" {
		return nil, fmt.Errorf("expected tcp or udp")
	}
	in := RouteInput{Host: q.Host, Network: q.Network, Port: q.Port, Process: q.Process, SigningID: q.SigningID, Hostname: systemDNSName(q.Hostname), SNI: enhancedDNSName(q.SNI)}
	if _, err := netip.ParseAddr(in.Host); err != nil {
		in.Host = systemDNSName(in.Host)
		if in.Host == "" || q.Hostname != "" {
			return nil, fmt.Errorf("provide a hostname or IP, and use hostname metadata only with an IP")
		}
	}
	if (q.SNI != "" && in.SNI == "") || (q.Hostname != "" && in.Hostname == "") {
		return nil, fmt.Errorf("invalid hostname evidence")
	}
	source, err := r.restoreDestination(&in, true)
	if err != nil {
		return nil, err
	}
	cfg, mode, sel := r.snapshot()
	d, err := cfg.Decide(context.WithValue(ctx, previewKey{}, true), in, mode, sel)
	out := object{"preview": true, "mode": mode, "host": in.policyHost(), "source": source, "destination": in.Host, "network": in.Network, "port": in.Port, "sni": in.SNI}
	if observed := r.observedRoute(in); observed != nil {
		out["observed"] = observed
	}
	if err != nil {
		out["incomplete"] = err.Error()
		return out, nil
	}
	out["rule"], out["payload"], out["index"], out["policy"], out["chain"], out["leaf"] = d.Rule, d.Payload, d.RuleIndex, d.Policy, d.Chain, d.Leaf
	return out, nil
}

func (r *Runtime) explainHandler(w http.ResponseWriter, req *http.Request) {
	var q routeQuery
	req.Body = http.MaxBytesReader(w, req.Body, 8192)
	if err := readBody(w, req, &q); err != nil {
		bad(w, err)
		return
	}
	out, err := r.explain(req.Context(), q)
	if err != nil {
		bad(w, err)
		return
	}
	reply(w, 200, out)
}

func previewBlocked(r routeRule, need string) error {
	return fmt.Errorf("%s requires %s; preview stopped before this rule", strings.ToUpper(r.kind), need)
}

// A simulation cannot reconstruct a prior process, rule snapshot or failed
// primary dial. Include the newest matching observation as separate evidence.
func (r *Runtime) observedRoute(in RouteInput) object {
	host, port := normalizedHost(in.policyHost()), strconv.Itoa(in.Port)
	var latest flowRecord
	matches := func(m flowMetadata, started time.Time) bool {
		return started.After(latest.started) && m.network == in.Network && m.destinationPort == port &&
			(in.Process == "" || in.Process == m.process) && (in.SigningID == "" || in.SigningID == m.signingID) &&
			(normalizedHost(m.host) == host || normalizedHost(m.sni) == host)
	}
	r.mu.RLock()
	for _, f := range r.active {
		if matches(f.metadata, f.started) {
			latest = f.snapshot("Active", time.Time{})
		}
	}
	for _, row := range r.recent {
		if matches(row.metadata, row.started) {
			latest = row
		}
	}
	r.mu.RUnlock()
	if latest.started.IsZero() {
		return nil
	}
	m := latest.metadata
	return object{"id": latest.id, "start": latest.started.UTC().Format(time.RFC3339Nano), "rule": latest.rule, "payload": latest.payload, "chain": latest.chain, "status": latest.status, "source": m.hostSource, "host": m.host, "sni": m.sni, "process": m.process, "inbound": m.inbound, "destinationIP": m.destinationIP}
}
