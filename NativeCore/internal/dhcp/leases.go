package dhcp

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Policy struct {
	Minimum uint32 `json:"min-lease-time"`
	Default uint32 `json:"default-lease-time"`
	Maximum uint32 `json:"max-lease-time"`
}

func (p Policy) Normalized() (Policy, error) {
	if p.Minimum == 0 {
		p.Minimum = 600
	}
	if p.Default == 0 {
		p.Default = 43200
	}
	if p.Maximum == 0 {
		p.Maximum = 86400
	}
	if p.Minimum > p.Default || p.Default > p.Maximum {
		return p, errors.New("DHCP lease times must satisfy min <= default <= max")
	}
	return p, nil
}

type Lease struct {
	Address string    `json:"address"`
	Client  string    `json:"client"`
	MAC     string    `json:"mac"`
	Host    string    `json:"host"`
	State   string    `json:"state"`
	Expires time.Time `json:"expires"`
	XID     uint32    `json:"xid"`
}
type book struct {
	plan    networkPlan
	mu      sync.Mutex
	policy  Policy
	file    string
	entries map[string]Lease
}

func openBook(dir string, p Policy) (*book, error) {
	return openBookOn(dir, p, isolatedPlan(), "gateway-leases.json")
}
func openBookOn(dir string, p Policy, plan networkPlan, filename string) (*book, error) {
	p, err := p.Normalized()
	if err != nil {
		return nil, err
	}
	b := &book{plan: plan, policy: p, entries: make(map[string]Lease)}
	if dir == "" {
		return b, nil
	}
	b.file = filepath.Join(dir, filename)
	data, err := os.ReadFile(b.file)
	if os.IsNotExist(err) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	var records []Lease
	if err = json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	owners := map[string]bool{}
	for _, l := range records {
		if !l.Expires.After(time.Now()) {
			continue
		}
		a, err := netip.ParseAddr(l.Address)
		if err != nil || !plan.inPool(a) || (l.State != "bound" && l.State != "offered" && l.State != "declined") {
			return nil, errors.New("invalid persisted DHCP lease")
		}
		if _, ok := b.entries[l.Address]; ok {
			return nil, errors.New("duplicate persisted address")
		}
		if l.State != "declined" {
			if l.Client == "" || owners[l.Client] {
				return nil, errors.New("invalid persisted DHCP client")
			}
			owners[l.Client] = true
		}
		b.entries[l.Address] = l
	}
	return b, nil
}
func expire(entries map[string]Lease, now time.Time) {
	for ip, l := range entries {
		if !l.Expires.After(now) {
			delete(entries, ip)
		}
	}
}
func sorted(entries map[string]Lease) []Lease {
	rows := make([]Lease, 0, len(entries))
	for _, l := range entries {
		rows = append(rows, l)
	}
	sort.Slice(rows, func(i, j int) bool {
		return netip.MustParseAddr(rows[i].Address).Less(netip.MustParseAddr(rows[j].Address))
	})
	return rows
}
func (b *book) list(now time.Time) []Lease {
	b.mu.Lock()
	defer b.mu.Unlock()
	expire(b.entries, now)
	return sorted(b.entries)
}
func (b *book) setPolicy(p Policy) { b.mu.Lock(); defer b.mu.Unlock(); b.policy = p }
func (b *book) save(entries map[string]Lease) error {
	if b.file == "" {
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(b.file), ".dhcp-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(sorted(entries))
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), b.file)
}
func (b *book) handle(raw []byte, now time.Time) ([]byte, error) {
	p, err := parse(raw)
	if err != nil || p.op != 1 {
		return nil, nil
	}
	return b.handlePacket(p, now)
}
func (b *book) handlePacket(p packet, now time.Time) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := maps.Clone(b.entries)
	expire(next, now)
	result := transition(next, b.policy, b.plan, p, now)
	if !maps.Equal(next, b.entries) {
		if err := b.save(next); err != nil {
			return nil, err
		}
		b.entries = next
	}
	return result, nil
}
func transition(entries map[string]Lease, policy Policy, plan networkPlan, p packet, now time.Time) []byte {
	client := p.client()
	requested := p.address(50)
	server := p.address(54)
	seconds := policy.Default
	if v := p.options[51]; len(v) == 4 {
		seconds = max(policy.Minimum, min(policy.Maximum, binary.BigEndian.Uint32(v)))
	}
	if server.IsValid() && server != plan.Server.Addr() {
		return nil
	}
	var owned Lease
	for _, l := range entries {
		if l.Client == client && l.State != "declined" {
			owned = l
			break
		}
	}
	switch p.kind {
	case discover:
		if server.IsValid() || !p.ci.IsUnspecified() {
			return nil
		}
		address := owned.Address
		if address == "" && plan.inPool(requested) {
			if _, ok := entries[requested.String()]; !ok {
				address = requested.String()
			}
		}
		if address == "" {
			for candidate := plan.First; candidate.IsValid() && !plan.Last.Less(candidate); candidate = candidate.Next() {
				if !plan.inPool(candidate) {
					continue
				}
				ip := candidate.String()
				if _, ok := entries[ip]; !ok {
					address = ip
					break
				}
			}
		}
		if address == "" {
			return nil
		}
		l := owned
		if l.State != "bound" {
			l = Lease{Address: address, Client: client, State: "offered", Expires: now.Add(time.Minute)}
		}
		l.MAC = p.mac.String()
		if h := p.hostname(); h != "" {
			l.Host = h
		}
		l.XID = p.xid
		entries[address] = l
		return reply(plan, p, offer, netip.MustParseAddr(address), seconds)
	case request:
		if requested.IsValid() && !p.ci.IsUnspecified() || server.IsValid() && !requested.IsValid() {
			return nil
		}
		ip := requested
		if !ip.IsValid() {
			ip = p.ci
		}
		if !ip.IsValid() || ip.IsUnspecified() {
			return nil
		}
		l, ok := entries[ip.String()]
		if !plan.inPool(ip) && !server.IsValid() {
			return nil
		}
		if !plan.inPool(ip) || (ok && l.Client != client) {
			return reply(plan, p, nak, netip.Addr{}, 0)
		}
		if !ok {
			if server.IsValid() {
				return reply(plan, p, nak, netip.Addr{}, 0)
			}
			return nil
		}
		if server.IsValid() {
			if p.xid != l.XID {
				return nil
			}
		} else if l.State != "bound" {
			return nil
		}
		l.State = "bound"
		l.Expires = now.Add(time.Duration(seconds) * time.Second)
		entries[ip.String()] = l
		return reply(plan, p, ack, ip, seconds)
	case release:
		if server == plan.Server.Addr() && !requested.IsValid() && owned.State == "bound" && owned.Address == p.ci.String() {
			delete(entries, owned.Address)
		}
	case decline:
		if server == plan.Server.Addr() && p.ci.IsUnspecified() && owned.Address == requested.String() {
			l := owned
			l.State = "declined"
			l.Client = ""
			l.Expires = now.Add(10 * time.Minute)
			entries[l.Address] = l
		}
	case inform:
		if !p.ci.IsUnspecified() {
			return reply(plan, p, ack, netip.Addr{}, 0)
		}
	}
	return nil
}
