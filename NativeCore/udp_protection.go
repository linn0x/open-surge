package main

func (c *CoreConfig) protection() string {
	if p := c.udpProtection.Load(); p != nil {
		return *p
	}
	return "rules"
}

func (c *CoreConfig) explicitDirect(d Decision) bool {
	return d.Policy == "DIRECT" && d.RuleIndex >= 0 && d.RuleIndex < len(c.compiled) && c.compiled[d.RuleIndex].kind != "MATCH"
}

func (f *flow) blockedBy(policy string) bool {
	if f.metadata.network != "udp" {
		return false
	}
	switch policy {
	case "strict":
		return f.metadata.destinationPort == "443"
	case "guarded":
		return f.decision.Leaf == "DIRECT" && !f.explicitUDP
	}
	return false
}

// The parent pipe serializes updates. Publish under the same lock as
// reload and dial admission. Close waits for writes and takes r.mu itself,
// so release the lock before draining affected flows and acknowledging.
func (r *Runtime) switchUDPProtection(policy string) bool {
	switch policy {
	case "rules", "strict", "guarded":
	default:
		return false
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return false
	}
	r.config.udpProtection.Store(&policy)
	var drain []*flow
	for _, f := range r.active {
		if f.blockedBy(policy) {
			drain = append(drain, f)
		}
	}
	r.mu.Unlock()
	for _, f := range drain {
		f.Close()
	}
	return true
}
