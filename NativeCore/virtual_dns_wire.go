package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"time"
)

const enhancedDNSMethod byte = 0x82
const enhancedDNSLease byte = 0xf0

func dnsRewriteKey(token []byte) []byte {
	h := hmac.New(sha256.New, token)
	h.Write([]byte("dns-rewrite-v1"))
	return h.Sum(nil)
}

// The DNS provider can rewrite verified replies, but its derived key cannot
// identify an application, open an outbound stream, or acquire a capture lease.
func (r *Runtime) serveDNSRewrites(client net.Conn, token []byte) {
	id, err := authenticateEnhancedFlow(client, dnsRewriteKey(token), enhancedDNSMethod)
	if err != nil || id.path != "" || id.signingID != "" {
		client.Write([]byte{1, 1})
		return
	}
	if _, err := client.Write([]byte{1, 0}); err != nil {
		return
	}
	for {
		client.SetReadDeadline(time.Now().Add(30 * time.Second))
		var sizes [4]byte
		if _, err := io.ReadFull(client, sizes[:]); err != nil {
			return
		}
		ql, al := int(binary.BigEndian.Uint16(sizes[:2])), int(binary.BigEndian.Uint16(sizes[2:]))
		if ql < 12 || al < 12 {
			return
		}
		pair := make([]byte, ql+al)
		if _, err := io.ReadFull(client, pair); err != nil {
			return
		}
		r.mu.RLock()
		cfg := r.config
		r.mu.RUnlock()
		answer := r.virtualDNS.rewrite(cfg, pair[:ql], pair[ql:])
		binary.BigEndian.PutUint16(sizes[:2], uint16(len(answer)))
		client.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Write(sizes[:2]); err != nil {
			return
		}
		if _, err := client.Write(answer); err != nil {
			return
		}
	}
}
