package main

import (
	"container/list"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var virtualIPv4 = netip.MustParsePrefix("198.19.0.0/16")
var virtualIPv6 = netip.MustParsePrefix("fd33:6f70:656e::/112")

const virtualTTL = 30 // Largest TTL advertised in DNS, in seconds.
const virtualRetention = 10 * time.Minute
const blockRefresh = time.Minute

func isVirtualIP(ip netip.Addr) bool {
	return virtualIPv4.Contains(ip.Unmap()) || virtualIPv6.Contains(ip)
}

type virtualDestination struct {
	name string
	ip   netip.Addr
}

type virtualBinding struct {
	target virtualDestination
	alias  netip.Addr
	until  time.Time
}

type virtualBlock struct {
	file    *os.File
	touched time.Time
}

type virtualDNSPool struct {
	mu        sync.Mutex
	dir       string
	leases    int
	closed    bool
	blocks    map[int]*virtualBlock
	nextBlock int
	free      []uint16
	// Expiration order is also most recently issued order. A hit renews the lease.
	age     list.List
	names   map[virtualDestination]*list.Element
	aliases map[netip.Addr]*list.Element
}

func newVirtualDNSPool(dir string) *virtualDNSPool {
	return &virtualDNSPool{dir: dir, nextBlock: rand.IntN(256), blocks: make(map[int]*virtualBlock),
		names: make(map[virtualDestination]*list.Element), aliases: make(map[netip.Addr]*list.Element)}
}

func (s *virtualDNSPool) acquireLease() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.leases++
	return true
}

func (s *virtualDNSPool) releaseLease() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leases--
}

func (s *virtualDNSPool) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, block := range s.blocks {
		if block.file != nil {
			block.file.Close()
		}
	}
}

// Lock a /24-sized block for this core. After a crash, other cores must
// quarantine its slots longer than the last published DNS TTL. Persist only
// block timestamps, never the hostnames visited by applications.
func (s *virtualDNSPool) reserveBlock(id int, now time.Time) *virtualBlock {
	if s.dir == "" {
		return &virtualBlock{touched: now}
	}
	dir := filepath.Join(s.dir, "virtual-dns-blocks")
	if os.MkdirAll(dir, 0700) != nil {
		return nil
	}
	name := filepath.Join(dir, fmt.Sprintf("%02x", id))
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	created := err == nil
	if os.IsExist(err) {
		f, err = os.OpenFile(name, os.O_RDWR, 0600)
	}
	if err != nil {
		return nil
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil
	}
	if !created {
		stat, err := f.Stat()
		if err != nil || now.Sub(stat.ModTime()) <= virtualRetention+blockRefresh {
			f.Close()
			return nil
		}
	}
	block := &virtualBlock{file: f}
	if !block.touch(now) {
		f.Close()
		return nil
	}
	return block
}

func (b *virtualBlock) touch(now time.Time) bool {
	if b.file != nil && (b.touched.IsZero() || now.Sub(b.touched) >= blockRefresh) {
		if _, err := b.file.WriteAt([]byte{1}, 0); err != nil {
			return false
		}
		if err := b.file.Sync(); err != nil {
			return false
		}
		b.touched = now
	}
	return true
}

func (s *virtualDNSPool) nextSlot(now time.Time) (uint16, bool) {
	if first := s.age.Front(); first != nil {
		old := first.Value.(virtualBinding)
		if !old.until.After(now) {
			s.age.Remove(first)
			delete(s.names, old.target)
			delete(s.aliases, old.alias)
			b := old.alias.As16()
			return uint16(b[14])<<8 | uint16(b[15]), true
		}
	}
	if len(s.free) == 0 {
		for range 256 {
			id := s.nextBlock
			s.nextBlock = (id + 1) % 256
			if s.blocks[id] != nil {
				continue
			}
			block := s.reserveBlock(id, now)
			if block == nil {
				continue
			}
			s.blocks[id] = block
			for n := 254; n >= 1; n-- {
				s.free = append(s.free, uint16(id*256+n))
			}
			break
		}
	}
	if len(s.free) == 0 {
		return 0, false
	}
	last := len(s.free) - 1
	slot := s.free[last]
	s.free = s.free[:last]
	return slot, true
}

// Caller holds mu for the entire response, including checking the live lease.
func (s *virtualDNSPool) assign(target virtualDestination, now time.Time) (netip.Addr, bool) {
	if e := s.names[target]; e != nil {
		b := e.Value.(virtualBinding)
		ip := b.alias.As16()
		if !s.blocks[int(ip[14])].touch(now) {
			return netip.Addr{}, false
		}
		b.until = now.Add(virtualRetention)
		e.Value = b
		s.age.MoveToBack(e)
		return b.alias, true
	}
	slot, ok := s.nextSlot(now)
	if !ok {
		return netip.Addr{}, false
	}
	hi, lo := byte(slot>>8), byte(slot)
	if !s.blocks[int(hi)].touch(now) {
		return netip.Addr{}, false
	}
	var alias netip.Addr
	if target.ip.Is4() {
		alias = netip.AddrFrom4([4]byte{198, 19, hi, lo})
	} else {
		b := virtualIPv6.Addr().As16()
		b[14], b[15] = hi, lo
		alias = netip.AddrFrom16(b)
	}
	e := s.age.PushBack(virtualBinding{target: target, alias: alias, until: now.Add(virtualRetention)})
	s.names[target], s.aliases[alias] = e, e
	return alias, true
}

func (s *virtualDNSPool) restore(alias netip.Addr) (virtualDestination, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.aliases[alias.Unmap()]; e != nil && !s.closed {
		b := e.Value.(virtualBinding)
		if time.Now().Before(b.until) {
			return b.target, true
		}
	}
	return virtualDestination{}, false
}

// Untouched blocks remain usable by existing private networks. An old
// core's recently issued block is quarantined even before the new DNS
// provider acquires its first lease.
func (s *virtualDNSPool) reserved(ip netip.Addr) bool {
	b := ip.As16()
	if b[15] == 0 || b[15] == 255 {
		return false
	}
	id := int(b[14])
	s.mu.Lock()
	ours := s.blocks[id] != nil
	s.mu.Unlock()
	if ours || s.dir == "" {
		return ours
	}
	stat, err := os.Stat(filepath.Join(s.dir, "virtual-dns-blocks", fmt.Sprintf("%02x", id)))
	return err == nil && time.Since(stat.ModTime()) <= virtualRetention+blockRefresh
}
