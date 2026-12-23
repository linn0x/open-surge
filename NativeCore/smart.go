package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const smartSiteTTL = time.Hour

type smartMetric struct {
	Delay             float64
	Last, FailedUntil time.Time
	Samples, Failures int
}
type smartUsage struct {
	Count float64
	Last  time.Time
}

type smartSite struct {
	RTT      map[string]float64
	Member   string
	Revision uint64
	Updated  time.Time
	Bad      map[string]time.Time
}
type smartData struct {
	Uses     map[string]smartUsage
	Tested   map[string]time.Time
	Policies map[string]smartMetric
	Sites    map[string]*smartSite
}
type smartStore struct {
	next    uint64
	mu      sync.Mutex
	flushMu sync.Mutex
	data    map[string]*smartData
	path    string
	dirty   uint64
}
type smartGroup struct {
	key    string
	weight map[string]float64
	ready  chan struct{}
	once   sync.Once
}

func compileSmart(g GroupConfig, policies map[string]PolicyConfig) (*smartGroup, error) {
	sg := &smartGroup{weight: map[string]float64{}, ready: make(chan struct{})}
	memberSet := map[string]bool{}
	defs := make([]PolicyConfig, 0, len(g.Proxies))
	for _, m := range g.Proxies {
		p, ok := policies[m]
		if !ok {
			return nil, fmt.Errorf("smart group requires proxy policies, invalid member %q", m)
		}
		if memberSet[m] {
			return nil, fmt.Errorf("duplicate smart group member %q", m)
		}
		memberSet[m] = true
		defs = append(defs, p)
	}
	for _, s := range strings.Split(g.Priority, ";") {
		if s == "" && g.Priority == "" {
			break
		}
		i := strings.LastIndexByte(s, ':')
		if i <= 0 {
			return nil, errors.New("invalid policy-priority expression")
		}
		re, e := regexp.Compile(s[:i])
		factor, err := strconv.ParseFloat(s[i+1:], 64)
		if e != nil || err != nil || factor <= 0 || math.IsNaN(factor) || math.IsInf(factor, 0) {
			return nil, errors.New("invalid policy-priority expression or factor")
		}
		for _, m := range g.Proxies {
			if _, exists := sg.weight[m]; !exists && re.MatchString(m) {
				sg.weight[m] = factor
			}
		}
	}
	for _, m := range g.Proxies {
		if sg.weight[m] == 0 {
			sg.weight[m] = 1
		}
	}
	payload, _ := json.Marshal([]any{g.Name, defs, sg.weight})
	sg.key = fmt.Sprintf("%x", sha256.Sum256(payload))
	return sg, nil
}
func openSmart(dir string) (*smartStore, error) {
	s := &smartStore{data: map[string]*smartData{}}
	if dir == "" {
		return s, nil
	}
	s.path = filepath.Join(dir, "smart-history.json")
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &s.data); err != nil || s.data == nil {
		return nil, errors.New("invalid smart group history")
	}
	for key, d := range s.data {
		if d == nil || d.Sites == nil || d.Policies == nil {
			return nil, fmt.Errorf("invalid smart history group %.12s", key)
		}
		for site, r := range d.Sites {
			if r == nil || time.Since(r.Updated) >= smartSiteTTL {
				delete(d.Sites, site)
			} else {
				if r.Revision == ^uint64(0) {
					return nil, errors.New("invalid smart history revision")
				}
				s.next = max(s.next, r.Revision)
				if r.Bad == nil {
					r.Bad = map[string]time.Time{}
				}
			}
		}
	}
	return s, nil
}
func (s *smartStore) flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.mu.Lock()
	if s.path == "" || s.dirty == 0 {
		s.mu.Unlock()
		return nil
	}
	gen := s.dirty
	path := s.path
	snap := make(map[string]*smartData, len(s.data))
	for k, d := range s.data {
		sd := &smartData{
			Uses:     maps.Clone(d.Uses),
			Tested:   maps.Clone(d.Tested),
			Policies: maps.Clone(d.Policies),
			Sites:    make(map[string]*smartSite, len(d.Sites)),
		}
		for sk, site := range d.Sites {
			sd.Sites[sk] = &smartSite{
				RTT:      maps.Clone(site.RTT),
				Member:   site.Member,
				Revision: site.Revision,
				Updated:  site.Updated,
				Bad:      maps.Clone(site.Bad),
			}
		}
		snap[k] = sd
	}
	s.mu.Unlock()

	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if err = storeSet(path, b); err != nil {
		return err
	}
	s.mu.Lock()
	if s.dirty == gen {
		s.dirty = 0
	}
	s.mu.Unlock()
	return nil
}
func (s *smartStore) periodic(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.flush(); err != nil {
				log.Printf("save smart history: %v", err)
			}
		}
	}
}
func (s *smartStore) group(key string) *smartData {
	d := s.data[key]
	if d == nil {
		d = &smartData{Policies: map[string]smartMetric{}, Sites: map[string]*smartSite{}}
		s.data[key] = d
	}
	return d
}
func smartSiteName(host string) string {
	host = normalizedHost(host)
	if net.ParseIP(host) == nil {
		if domain, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			return domain
		}
	}
	return host
}
func (s *smartStore) plan(g *smartGroup, members []string, host string) ([]string, uint64) {
	return s.planWithAvoidance(g, members, host, nil)
}
func (s *smartStore) planWithAvoidance(g *smartGroup, members []string, host string, avoided map[string]bool) ([]string, uint64) {
	return s.rank(g, members, host, avoided, false)
}
func (s *smartStore) rank(g *smartGroup, members []string, host string, avoided map[string]bool, preview bool) ([]string, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.data[g.key]
	if d == nil {
		if preview {
			d = &smartData{}
		} else {
			d = s.group(g.key)
		}
	}
	if host == "" {
		order := append([]string(nil), members...)
		usage := func(member string) float64 {
			u := d.Uses[member]
			return u.Count * math.Exp(-time.Since(u.Last).Hours())
		}
		sort.SliceStable(order, func(i, j int) bool { return usage(order[i]) > usage(order[j]) })
		return order, 0
	}
	name := smartSiteName(host)
	now := time.Now()
	site := d.Sites[name]
	if preview && (site == nil || now.Sub(site.Updated) >= smartSiteTTL) {
		site = &smartSite{}
	} else if site == nil || now.Sub(site.Updated) >= smartSiteTTL {
		if len(d.Sites) >= 4096 {
			var oldest string
			var first time.Time
			for k, v := range d.Sites {
				if first.IsZero() || v.Updated.Before(first) {
					oldest, first = k, v.Updated
				}
			}
			delete(d.Sites, oldest)
		}
		s.next++
		revision := s.next
		site = &smartSite{Bad: map[string]time.Time{}, Updated: now, Revision: revision}
		d.Sites[name] = site
	}
	type candidate struct {
		name   string
		score  float64
		failed bool
		tie    uint32
	}
	list := make([]candidate, 0, len(members))
	for _, m := range members {
		metric := d.Policies[m]
		score := metric.Delay
		if score <= 0 || now.Sub(metric.Last) > 24*time.Hour {
			score = 250
		}
		if local := site.RTT[m]; local > 0 {
			score = .4*score + .6*local
		}
		score *= g.weight[m]
		hash := fnv.New32a()
		_, _ = io.WriteString(hash, name+"\x00"+m)
		list = append(list, candidate{m, score, site.Bad[m].After(now) || metric.FailedUntil.After(now), hash.Sum32()})
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if avoided[a.name] != avoided[b.name] {
			return !avoided[a.name]
		}
		if a.failed != b.failed {
			return !a.failed
		}
		if a.score != b.score {
			return a.score < b.score
		}
		return a.tie < b.tie
	})
	order := make([]string, 0, len(list))
	for i, c := range list {
		if c.name == site.Member && avoided[c.name] == avoided[list[0].name] && c.failed == list[0].failed && c.score <= list[0].score*1.3+30 {
			copy(list[1:i+1], list[:i])
			list[0] = c
			break
		}
	}
	for _, c := range list {
		order = append(order, c.name)
	}
	if preview {
		return order, site.Revision
	}
	if site.Member != order[0] {
		site.Member = order[0]
		s.next++
		site.Revision = s.next
		s.dirty++
	}
	site.Updated = now
	return order, site.Revision
}
func (s *smartStore) sample(g *smartGroup, host, member string, rev uint64, delay time.Duration, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	d := s.group(g.key)
	site := d.Sites[smartSiteName(host)]
	if host != "" && (site == nil || site.Revision != rev || site.Member != member) {
		return
	}
	m := d.Policies[member]
	if host == "" {
		if d.Tested == nil {
			d.Tested = map[string]time.Time{}
		}
		d.Tested[member] = now
	}
	if failed {
		// Repeated outages should not attract fresh sites every 30 seconds.
		if now.Sub(m.Last) > 10*time.Minute {
			m.Failures = 0
		}
		m.Failures = min(5, max(0, m.Failures)+1)
		m.FailedUntil = now.Add(min(5*time.Minute, 30*time.Second<<(m.Failures-1)))
		if site != nil {
			site.Bad[member] = now.Add(5 * time.Minute)
		}
	} else {
		ms := math.Max(1, float64(delay)/float64(time.Millisecond))
		weight := math.Min(.8, math.Max(.15, 1-math.Exp(-now.Sub(m.Last).Seconds()/300)))
		if m.Samples == 0 {
			m.Delay = ms
		} else {
			m.Delay = (1-weight)*m.Delay + weight*ms
		}
		m.Failures = 0
		m.FailedUntil = time.Time{}
		m.Samples++
		if site != nil {
			if site.RTT == nil {
				site.RTT = map[string]float64{}
			}
			if old := site.RTT[member]; old > 0 {
				site.RTT[member] = .75*old + .25*ms
			} else {
				site.RTT[member] = ms
			}
			delete(site.Bad, member)
			site.Updated = now
		}
	}
	m.Last = now
	d.Policies[member] = m
	s.dirty++
}
func (s *smartStore) use(g *smartGroup, member string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.group(g.key)
	if d.Uses == nil {
		d.Uses = map[string]smartUsage{}
	}
	u := d.Uses[member]
	u.Count = 1 + u.Count*math.Exp(-time.Since(u.Last).Hours())
	u.Last = time.Now()
	d.Uses[member] = u
	s.dirty++
}
func (s *smartStore) retry(g *smartGroup, host, member string, rev uint64) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	site := s.group(g.key).Sites[smartSiteName(host)]
	if site == nil {
		return 0, false
	}
	if site.Revision != rev {
		return site.Revision, site.Member == member
	}
	site.Member = member
	s.next++
	site.Revision = s.next
	site.Updated = time.Now()
	s.dirty++
	return site.Revision, true
}

type smartConn struct {
	net.Conn
	store        *smartStore
	group        *smartGroup
	host, member string
	revision     uint64
	udp          bool
	started      time.Time
	once         sync.Once
	writeOnce    sync.Once
	timerMu      sync.Mutex
	timer        *time.Timer
	finished     bool
}

func (c *smartConn) finish(failed bool) {
	c.once.Do(func() {
		c.timerMu.Lock()
		c.finished = true
		if c.timer != nil {
			c.timer.Stop()
		}
		c.timerMu.Unlock()
		delay := time.Since(c.started)
		if !failed && !c.udp {
			delay += time.Duration(smartLossPenalty(c.Conn) * float64(time.Millisecond))
		}
		c.store.sample(c.group, c.host, c.member, c.revision, delay, failed)
	})
}
func (c *smartConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.finish(false)
	} else if err != nil && !errors.Is(err, net.ErrClosed) {
		c.finish(true)
	}
	return n, err
}
func (c *smartConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.finish(true)
	} else if n > 0 && c.udp {
		c.writeOnce.Do(func() {
			c.timerMu.Lock()
			defer c.timerMu.Unlock()
			if !c.finished {
				c.timer = time.AfterFunc(3*time.Second, func() { c.finish(true) })
			}
		})
	}
	return n, err
}
func (c *smartConn) Close() error {
	c.timerMu.Lock()
	c.finished = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.timerMu.Unlock()
	return c.Conn.Close()
}
func (c *smartConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return io.ErrClosedPipe
}

func (c *CoreConfig) dialDecision(ctx context.Context, network, host string, d *Decision, sel map[string]string) (net.Conn, error) {
	if len(d.Chain) < 2 {
		return c.DialSelected(ctx, network, d.Address, d.Leaf, sel)
	}
	groupName := d.Chain[len(d.Chain)-2]
	group := c.smartGroups[groupName]
	if group == nil {
		return c.DialSelected(ctx, network, d.Address, d.Leaf, sel)
	}
	choices := c.choices()
	if pin := choices.pinned[groupName]; pin != "" {
		d.Leaf = pin
		d.Chain[len(d.Chain)-1] = pin
		conn, err := c.DialSelected(ctx, network, d.Address, pin, sel)
		if err == nil {
			c.smart.use(group, pin)
		}
		return conn, err
	}
	order, rev := c.smart.planWithAvoidance(group, c.groupByName[groupName].Proxies, host, choices.avoided)
	var err error
	for i, member := range order {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if i > 0 {
			next, ok := c.smart.retry(group, host, member, rev)
			if !ok {
				continue
			}
			rev = next
		}
		started := time.Now()
		d.Leaf = member
		d.Chain[len(d.Chain)-1] = member
		conn, e := c.DialSelected(ctx, network, d.Address, member, sel)
		if e == nil {
			c.smart.use(group, member)
			return &smartConn{Conn: conn, store: c.smart, group: group, host: host, member: member, revision: rev, udp: network == "udp", started: started}, nil
		}
		err = e
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c.smart.sample(group, host, member, rev, 0, true)
	}
	if err == nil {
		err = errors.New("smart group has no available policy")
	}
	return nil, err
}

// Probe frequent policies and rotate the remaining slots through the oldest tests.
func (s *smartStore) probeMembers(sg *smartGroup, members []string) []string {
	if len(members) <= 12 {
		return members
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.group(sg.key)
	order := append([]string(nil), members...)
	now := time.Now()
	usage := func(m string) float64 { u := d.Uses[m]; return u.Count * math.Exp(-now.Sub(u.Last).Hours()) }
	sort.SliceStable(order, func(i, j int) bool { return usage(order[i]) > usage(order[j]) })
	tail := order[6:]
	sort.SliceStable(tail, func(i, j int) bool { return d.Tested[tail[i]].Before(d.Tested[tail[j]]) })
	return order[:12]
}

func (c *CoreConfig) probeGroup(ctx context.Context, g GroupConfig, members []string, explicit probeOptions, sel map[string]string) map[string]time.Duration {
	results := map[string]time.Duration{}
	var mu sync.Mutex
	var workers sync.WaitGroup
	jobs := make(chan string)
	for range min(6, len(members)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for m := range jobs {
				options := c.effectiveProbe(m, explicit, g)
				elapsed, err := c.probePolicy(ctx, m, options, sel, false)
				if err != nil {
					elapsed = -1
				}
				mu.Lock()
				results[m] = elapsed
				mu.Unlock()
			}
		}()
	}
	for _, m := range members {
		select {
		case <-ctx.Done():
			break
		case jobs <- m:
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	workers.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retired || ctx.Err() != nil {
		return results
	}
	sg := c.smartGroups[g.Name]
	if c.health[g.Name] == nil {
		c.health[g.Name] = map[string]time.Duration{}
	}
	for m, elapsed := range results {
		c.health[g.Name][m] = elapsed
		if sg != nil {
			c.smart.sample(sg, "", m, 0, elapsed, elapsed < 0)
		}
	}
	if sg != nil {
		sg.once.Do(func() { close(sg.ready) })
	}
	return results
}
func (c *CoreConfig) monitorSmart(ctx context.Context, g GroupConfig, selections func() map[string]string) {
	sg := c.smartGroups[g.Name]
	defer sg.once.Do(func() { close(sg.ready) })
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		var sel map[string]string
		if selections != nil {
			sel = selections()
		}
		members := c.smart.probeMembers(sg, g.Proxies)
		c.probeGroup(ctx, g, members, probeOptions{}, sel)
		timer.Reset(5 * time.Minute)
	}
}
