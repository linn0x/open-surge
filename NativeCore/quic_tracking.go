package main

import (
	"bytes"
	"sync"
	"time"
)

// Connection IDs are hints for classification, never authentication or
// permission to reuse a route. Every new endpoint still goes through dial.
type cidKey struct {
	scope  string
	prefix [8]byte
}
type cidEntry struct {
	id      []byte
	expires time.Time
}
type quicTracker struct {
	mu      sync.Mutex
	entries map[cidKey]cidEntry
	ring    []cidKey
	next    int
}

const maxTrackedCIDs = 1024

// Only use IDs long enough to make unrelated short-header matches unlikely.
// A client DCID or a server SCID may appear on the next outbound path.
func (q *quicTracker) remember(scope string, b []byte, reply bool) {
	if len(b) < 7 || b[0]&0xc0 != 0xc0 || identifyDatagram(b) != "QUIC" {
		return
	}
	end := 6 + int(b[5])
	id := b[6:end]
	if reply {
		id = b[end+1 : end+1+int(b[end])]
	}
	if len(id) < 8 {
		return
	}
	key := cidKey{scope, [8]byte(id)}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.entries == nil {
		q.entries = make(map[cidKey]cidEntry)
	}
	if _, found := q.entries[key]; !found {
		if len(q.ring) < maxTrackedCIDs {
			q.ring = append(q.ring, key)
		} else {
			delete(q.entries, q.ring[q.next])
			q.ring[q.next] = key
			q.next = (q.next + 1) % maxTrackedCIDs
		}
	}
	q.entries[key] = cidEntry{bytes.Clone(id), time.Now().Add(udpIdle)}
}

func (q *quicTracker) classify(scope string, b []byte) string {
	proto := identifyDatagram(b)
	if proto == "QUIC" {
		q.remember(scope, b, false)
		return proto
	}
	// Short headers do not encode the CID length. Match the entire previously
	// observed ID, with room for a protected packet number and sample.
	if proto != "UDP" || len(b) < 29 || b[0]&0xc0 != 0x40 {
		return proto
	}
	key := cidKey{scope, [8]byte(b[1:])}
	q.mu.Lock()
	defer q.mu.Unlock()
	if entry, ok := q.entries[key]; ok && len(b) >= 21+len(entry.id) && bytes.HasPrefix(b[1:], entry.id) && time.Now().Before(entry.expires) {
		entry.expires = time.Now().Add(udpIdle)
		q.entries[key] = entry
		return "QUIC"
	}
	return proto
}
