package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"

	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type inboundKey struct{}
type object = map[string]any

type ruleCounter struct {
	cfg  *CoreConfig
	hits []uint64
}

type Runtime struct {
	quicIDs           quicTracker
	virtualDNS        *virtualDNSPool
	up, down          int64
	next              atomic.Uint64
	counter           atomic.Pointer[ruleCounter]
	selectionsSnap    atomic.Pointer[map[string]string]
	moduleBridge      *moduleBridge
	flowToken         []byte
	notices           []object
	noticeID          uint64
	scriptSlots       chan struct{}
	localScriptPort   int
	scriptWriteOrigin string
	debugListenerID   string
	debugListenerPort int
	gateway           gatewayManager
	packets           packetGateway
	routes            systemRoutes
	scriptValues      map[string]string
	scriptTasks       sync.WaitGroup
	lifetime          context.Context
	cancelDials       context.CancelFunc
	pending           sync.WaitGroup
	mu                sync.RWMutex
	config            *CoreConfig
	configRevision    uint64
	mode              string
	selections        map[string]string
	stateDir          string
	active            map[string]*flow
	recent            []flowRecord
	recentHead        int
	ruleHits          []uint64
	cancelHealth      context.CancelFunc
	closed            bool
}

type flow struct {
	explicitUDP bool
	ioMu        sync.Mutex
	closing     bool
	ioPending   sync.WaitGroup
	net.Conn
	id       string
	runtime  *Runtime
	metadata flowMetadata
	decision Decision
	started  time.Time
	up, down atomic.Int64
	once     sync.Once
}

func newRuntime(cfg *CoreConfig, stateDir string) (*Runtime, error) {
	hits := make([]uint64, len(cfg.Rules))
	rt := &Runtime{scriptSlots: make(chan struct{}, 2), config: cfg, configRevision: 1, mode: cfg.Mode, selections: map[string]string{},
		active: make(map[string]*flow), ruleHits: hits, stateDir: stateDir}
	rt.virtualDNS = newVirtualDNSPool(stateDir)
	cfg.virtualDNS = rt.virtualDNS
	rt.counter.Store(&ruleCounter{cfg: cfg, hits: hits})
	if stateDir != "" {
		data, err := os.ReadFile(filepath.Join(stateDir, "selections.json"))
		if err == nil {
			if err = json.Unmarshal(data, &rt.selections); err != nil {
				return nil, fmt.Errorf("read policy selections: %w", err)
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	smart, err := openSmart(stateDir)
	if err != nil {
		return nil, err
	}
	cfg.smart = smart
	rt.lifetime, rt.cancelDials = context.WithCancel(context.Background())
	if stateDir != "" {
		go smart.periodic(rt.lifetime)
	}
	if err := rt.loadScriptValues(); err != nil {
		rt.cancelDials()
		return nil, err
	}
	rt.publishValidSelections()
	rt.activateScripts("engine-started")
	rt.startHealth()
	return rt, nil
}

func (r *Runtime) startHealth() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancelHealth = cancel
	go r.config.RunHealthChecks(ctx, func() map[string]string {
		_, _, selected := r.snapshot()
		return selected
	})
}
func groupMembers(cfg *CoreConfig, name string) ([]string, string) {
	if name == "GLOBAL" {
		list := make([]string, 0, len(cfg.Proxies)+len(cfg.Groups)+2)
		list = append(list, "DIRECT", "REJECT")
		for _, p := range cfg.Proxies {
			list = append(list, p.Name)
		}
		for _, g := range cfg.Groups {
			list = append(list, g.Name)
		}
		return list, "select"
	}
	if g, ok := cfg.groupByName[name]; ok {
		return g.Proxies, g.Type
	}
	return nil, ""
}

// A request admitted before a reload may still be reading the old selection map.
func (r *Runtime) publishValidSelections() {
	next := make(map[string]string, len(r.selections))
	for group, name := range r.selections {
		members, kind := groupMembers(r.config, group)
		if kind == "select" && slices.Contains(members, name) {
			next[group] = name
		}
	}
	r.selections = next
	r.selectionsSnap.Store(&next)
}
func (r *Runtime) currentSelections() map[string]string {
	if p := r.selectionsSnap.Load(); p != nil {
		return *p
	}
	return nil
}

func (r *Runtime) choose(group, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return net.ErrClosed
	}
	return r.chooseLocked(group, name)
}
func (r *Runtime) chooseLocked(group, name string) error {
	members, kind := groupMembers(r.config, group)
	if kind != "" && kind != "select" && (name == "" || slices.Contains(members, name)) {
		next := r.config.choices().copy()
		if name == "" {
			delete(next.pinned, group)
		} else {
			next.pinned[group] = name
		}
		r.config.automatic.Store(next)
		return nil
	}
	if kind != "select" || !slices.Contains(members, name) {
		return errors.New("invalid selection for this group")
	}
	next := maps.Clone(r.selections)
	next[group] = name
	if r.stateDir != "" {
		data, err := json.Marshal(next)
		if err != nil {
			return err
		}
		f, err := os.CreateTemp(r.stateDir, ".selection-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err = os.Rename(f.Name(), filepath.Join(r.stateDir, "selections.json")); err != nil {
			return err
		}
	}
	r.selections = next
	r.selectionsSnap.Store(&next)
	return nil
}

func (r *Runtime) snapshot() (*CoreConfig, string, map[string]string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	sel := r.currentSelections()
	if sel == nil {
		sel = maps.Clone(r.selections)
	}
	return r.config, r.mode, sel
}

func (r *Runtime) needsRouteSNI() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return !r.closed && r.mode == "rule" && r.config.published.Load().needsSNI
}
func (r *Runtime) reload(cfg *CoreConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return net.ErrClosed
	}
	if err := cfg.checkPonteDebugPort(r.debugListenerPort); err != nil {
		return err
	}
	if cfg.SnellServer != r.config.SnellServer || cfg.deviceBind() != r.config.deviceBind() || cfg.MixedPort != r.config.MixedPort || cfg.ExternalController != r.config.ExternalController || cfg.Secret != r.config.Secret || cfg.BindAddress != r.config.BindAddress || !sameForwardListeners(cfg.byListener, r.config.byListener) {
		return errors.New("listener or controller changes require a restart")
	}
	r.cancelHealth()
	r.config.retireRules()
	r.config.retireDNS()
	r.config.h2Sessions.retire()
	r.config.snellSessions.retire()
	r.config.advancedSessions.retire()
	cfg.virtualDNS = r.virtualDNS
	cfg.udpProtection.Store(r.config.udpProtection.Load())
	cfg.smart = r.config.smart
	cfg.automatic.Store(r.config.choices().forConfig(cfg))
	r.config.scriptHost.Load().cancel()
	r.notices = nil
	r.localScriptPort = 0
	r.scriptWriteOrigin = ""
	r.config = cfg
	r.configRevision++
	r.routes.stop("", false)
	r.gateway.policy(cfg.DHCP)
	hits := make([]uint64, len(cfg.Rules))
	r.ruleHits = hits
	r.counter.Store(&ruleCounter{cfg: cfg, hits: hits})
	r.mode = cfg.Mode
	r.publishValidSelections()
	r.startHealth()
	r.activateScripts("profile-reloaded")
	return nil
}
func (r *Runtime) Close() {
	r.routes.stop("", true)
	r.packets.close(true)
	r.gateway.close(true)
	r.mu.Lock()
	r.closed = true
	r.cancelDials()
	r.config.retireRules()
	r.config.retireDNS()
	r.config.h2Sessions.retire()
	r.config.snellSessions.retire()
	r.config.advancedSessions.retire()
	r.cancelHealth()
	all := maps.Clone(r.active)
	r.mu.Unlock()
	for _, conn := range all {
		conn.Close()
	}
	r.virtualDNS.close()
	r.pending.Wait()
	r.scriptTasks.Wait()
	if err := r.config.smart.flush(); err != nil {
		log.Printf("save smart history: %v", err)
	}
}

// A policy decision belongs to one logical request even when HTTP reuses a
// connection. Reevaluate rules and allocate its counters before checking out
// a transport. Connect and publish the flow only after this decision.
type dialPlan struct {
	ctx                            context.Context
	done                           func()
	cfg                            *CoreConfig
	sel                            map[string]string
	network, address, source, host string
	decision                       Decision
	flow                           *flow
}

func (r *Runtime) Dial(ctx context.Context, network, address, source string) (net.Conn, error) {
	p, err := r.planDial(ctx, network, address, source)
	if err != nil {
		return nil, err
	}
	defer p.done()
	return p.fresh()
}

func (r *Runtime) planDial(ctx context.Context, network, address, source string) (*dialPlan, error) {
	// Admission and the shutdown barrier share the registry lock. Once sealed,
	// the wait group cannot gain a new worker while Close is waiting.
	r.mu.Lock()
	if r.closed || !deviceAdmissionValid(ctx, r.config) {
		r.mu.Unlock()
		return nil, net.ErrClosed
	}
	r.pending.Add(1)
	cfg, mode, sel := r.config, r.mode, r.currentSelections()
	r.mu.Unlock()
	if sel == nil {
		sel = map[string]string{}
	}

	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.lifetime, cancel)
	done := func() { stop(); cancel(); r.pending.Done() }
	prepared := false
	defer func() {
		if !prepared {
			done()
		}
	}()
	inPort := cfg.MixedPort
	var forward portForward
	if listen, ok := ctx.Value(forwardListenerKey{}).(string); ok {
		var found bool
		forward, found = cfg.byListener[listen]
		if !found {
			return nil, errors.New("port forwarding listener has been removed")
		}
		address = forward.Target
		inPort = forward.port
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid destination port")
	}
	src, srcPortText, _ := net.SplitHostPort(source)
	srcPort, _ := strconv.Atoi(srcPortText)
	var proc, signingID string
	if original, ok := ctx.Value(enhancedFlowKey{}).(*enhancedFlowIdentity); ok {
		proc, signingID = original.path, original.signingID
	} else {
		proc = localProcess(network, src, srcPort, inPort)
	}
	input := RouteInput{Host: host, Port: port, Network: network, SourceIP: src, SourcePort: srcPort, Process: proc, SigningID: signingID, Protocol: routeProtocol(ctx), InPort: inPort}
	input.Hostname, input.SNI = routeHostname(ctx), routeSNI(ctx)
	_, enhanced := ctx.Value(enhancedFlowKey{}).(*enhancedFlowIdentity)
	origin, err := r.restoreDestination(&input, enhanced)
	if err != nil {
		return nil, err
	}
	if input.Host != host {
		host = input.Host
		address = net.JoinHostPort(host, portText)
	}
	decision, err := cfg.forwardDecision(ctx, input, forward, mode, sel)
	if err != nil {
		return nil, err
	}
	if network == "tcp" && decision.Leaf == "DIRECT" {
		routedHost, _, _ := net.SplitHostPort(decision.Address)
		if (net.ParseIP(routedHost).IsLoopback() || strings.EqualFold(routedHost, "localhost")) && port == cfg.MixedPort {
			return nil, errors.New("proxy loop")
		}
		if forward.Listen != "" && cfg.forwardCycle(forward, decision.Address) {
			return nil, errors.New("port forwarding cycle")
		}
	}
	if decision.RuleIndex >= 0 {
		if rc := r.counter.Load(); rc != nil && rc.cfg == cfg && decision.RuleIndex < len(rc.hits) {
			atomic.AddUint64(&rc.hits[decision.RuleIndex], 1)
		}
	}
	kind, _ := ctx.Value(inboundKey{}).(string)
	f := &flow{explicitUDP: network == "udp" && cfg.explicitDirect(decision), runtime: r, id: strconv.FormatUint(r.next.Add(1), 10), started: time.Now(), decision: decision,
		metadata: flowMetadata{hostSource: origin, network: network, host: input.policyHost(), sni: input.SNI, destinationPort: portText, sourceIP: src,
			sourcePort: srcPortText, inboundPort: inPort, process: proc, signingID: signingID, inbound: kind}}
	if net.ParseIP(host) != nil {
		f.metadata.destinationIP = host
	}
	prepared = true
	return &dialPlan{ctx: ctx, done: done, cfg: cfg, sel: sel, network: network, address: address, source: source, host: input.policyHost(), decision: decision, flow: f}, nil
}

func (p *dialPlan) fresh() (net.Conn, error) {
	conn, err := p.cfg.dialDecision(p.ctx, p.network, p.host, &p.decision, p.sel)
	f, err := p.track(conn, err)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (p *dialPlan) track(conn net.Conn, err error) (*flow, error) {
	f := p.flow
	r := f.runtime
	decision := p.decision
	f.decision = decision
	if !strings.EqualFold(p.cfg.LogLevel, "error") && !strings.EqualFold(p.cfg.LogLevel, "warning") {
		display := decision.Rule
		if decision.Payload != "" {
			display += "(" + decision.Payload + ")"
		}
		log.Printf("[%s] %s(%s) --> %s match %s using %s", strings.ToUpper(p.network), p.source, f.metadata.process, p.address, display, strings.Join(decision.Chain, " → "))
	}
	if err != nil {
		status := "Failed"
		if isRejectPolicy(decision.Leaf) {
			status = "Rejected"
		}
		record := f.snapshot(status, time.Now())
		record.failure = err.Error()
		r.mu.Lock()
		r.archive(record)
		r.mu.Unlock()
		return nil, err
	}
	f.Conn = conn
	if decision.Leaf == "DIRECT" {
		f.setRemoteIP(conn)
	}
	r.mu.Lock()
	// A dial admitted before a switch must not publish a disallowed flow.
	if r.closed || !deviceAdmissionValid(p.ctx, r.config) || f.blockedBy(r.config.protection()) {
		r.mu.Unlock()
		conn.Close()
		return nil, net.ErrClosed
	}
	r.active[f.id] = f
	r.mu.Unlock()
	return f, nil
}

// Caller owns this flow exclusively or holds runtime.mu.
func (f *flow) setRemoteIP(conn net.Conn) {
	addr := conn.RemoteAddr()
	if tcp, ok := addr.(*net.TCPAddr); ok {
		f.metadata.destinationIP = tcp.IP.String()
		return
	}
	if addr != nil {
		if ip, _, err := net.SplitHostPort(addr.String()); err == nil {
			f.metadata.destinationIP = ip
		}
	}
}

func (f *flow) startIO() bool {
	f.ioMu.Lock()
	defer f.ioMu.Unlock()
	if f.closing {
		return false
	}
	f.ioPending.Add(1)
	return true
}
func (f *flow) Read(b []byte) (int, error) {
	if !f.startIO() {
		return 0, net.ErrClosed
	}
	defer f.ioPending.Done()
	n, e := f.Conn.Read(b)
	if n > 0 {
		f.down.Add(int64(n))
		atomic.AddInt64(&f.runtime.down, int64(n))
	}
	return n, e
}
func (f *flow) Write(b []byte) (int, error) {
	if !f.startIO() {
		return 0, net.ErrClosed
	}
	defer f.ioPending.Done()
	n, e := f.Conn.Write(b)
	if n > 0 {
		f.up.Add(int64(n))
		atomic.AddInt64(&f.runtime.up, int64(n))
	}
	return n, e
}
func (f *flow) CloseWrite() error {
	if cw, ok := f.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return io.ErrClosedPipe
}

type flowMetadata struct {
	hostSource                                         string
	network, host, sni, destinationPort, destinationIP string
	sourceIP, sourcePort, process, signingID, inbound  string
	inboundPort                                        int
}

type flowRecord struct {
	id, rule, payload, status, failure string
	started, ended                     time.Time
	metadata                           flowMetadata
	chain                              []string
	up, down                           int64
}

func (f *flow) snapshot(status string, ended time.Time) flowRecord {
	return flowRecord{id: f.id, rule: f.decision.Rule, payload: f.decision.Payload, chain: f.decision.Chain,
		started: f.started, ended: ended, status: status, metadata: f.metadata, up: f.up.Load(), down: f.down.Load()}
}

func (entry flowRecord) object() object {
	m := entry.metadata
	metadata := object{"network": m.network, "host": m.host, "destinationPort": m.destinationPort,
		"sourceIP": m.sourceIP, "sourcePort": m.sourcePort, "inboundPort": m.inboundPort, "process": m.process, "type": m.inbound}
	if m.hostSource != "" {
		metadata["hostSource"] = m.hostSource
	}
	if m.signingID != "" {
		metadata["sourceAppSigningIdentifier"] = m.signingID
		if m.process == "" {
			metadata["process"] = m.signingID
		}
	}
	if m.destinationIP != "" {
		metadata["destinationIP"] = m.destinationIP
	}
	if m.sni != "" {
		metadata["sni"] = m.sni
	}
	o := object{"id": entry.id, "start": entry.started.UTC().Format(time.RFC3339Nano), "metadata": metadata,
		"rule": entry.rule, "rulePayload": entry.payload, "chains": entry.chain, "upload": entry.up, "download": entry.down, "status": entry.status}
	if !entry.ended.IsZero() {
		o["end"] = entry.ended.UTC().Format(time.RFC3339Nano)
	}
	if entry.failure != "" || entry.status == "Failed" || entry.status == "Rejected" {
		o["error"] = entry.failure
	}
	return o
}

// Archive the immutable values on the forwarding path. JSON maps and timestamp
// strings are constructed only when a dashboard or API client requests history.
func (r *Runtime) archive(item flowRecord) {
	const limit = 500
	if len(r.recent) < limit {
		r.recent = append(r.recent, item)
		return
	}
	r.recent[r.recentHead] = item
	r.recentHead = (r.recentHead + 1) % limit
}

func (r *Runtime) recentSnapshot() []object {
	items, _ := r.recentSnapshotAfter("")
	return items
}

// The latest completion identifies the entire append-only, bounded history.
// Its end time also distinguishes equal flow IDs across core restarts.
func (r *Runtime) recentSnapshotAfter(previous string) ([]object, string) {
	r.mu.RLock()
	cursor := "empty"
	if n := len(r.recent); n > 0 {
		last := &r.recent[(r.recentHead+n-1)%n]
		cursor = last.id + "-" + strconv.FormatInt(last.ended.UnixNano(), 10)
	}
	if cursor == previous {
		r.mu.RUnlock()
		return nil, cursor
	}
	items := make([]flowRecord, len(r.recent))
	n := copy(items, r.recent[r.recentHead:])
	copy(items[n:], r.recent[:r.recentHead])
	r.mu.RUnlock()
	out := make([]object, len(items))
	for i, item := range items {
		out[i] = item.object()
	}
	return out, cursor
}

func (f *flow) Close() error {
	var err error
	f.once.Do(func() {
		f.ioMu.Lock()
		f.closing = true
		f.ioMu.Unlock()
		err = f.Conn.Close()
		f.ioPending.Wait()
		r := f.runtime
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.active, f.id)
		r.archive(f.snapshot("Completed", time.Now()))
	})
	return err
}
