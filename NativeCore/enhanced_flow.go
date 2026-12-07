package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gofrs/uuid/v5"
)

const enhancedSOCKSMethod byte = 0x80

// Read exactly the UUID, leaving subsequent module replies on the same pipe.
func readEnhancedFlowToken(r io.Reader) ([]byte, error) {
	key := make([]byte, 36)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, errors.New("incomplete enhanced flow launch key")
	}
	id, err := uuid.FromString(string(key))
	if err != nil || id.Version() != uuid.V4 || id.Variant() != uuid.VariantRFC9562 {
		return nil, errors.New("invalid enhanced flow launch key")
	}
	return key, nil
}

type enhancedFlowKey struct{}

type enhancedFlowIdentity struct {
	path      string
	signingID string
	udpTag    []byte
}

func loopbackEndpoint(addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	return ok && tcp.IP.IsLoopback()
}

func enhancedMAC(key []byte, role string, clientNonce, serverNonce, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(role))
	mac.Write(clientNonce)
	mac.Write(serverNonce)
	mac.Write(payload)
	return mac.Sum(nil)
}

// Private SOCKS method shared with the transparent proxy extension. Each
// side proves possession of the per-core launch key before data forwarding.
// The fixed header is version, then path and signing-ID byte lengths (uint16 BE).
func authenticateEnhancedFlow(conn net.Conn, key []byte) (*enhancedFlowIdentity, error) {
	var clientNonce, serverNonce [32]byte
	if _, err := io.ReadFull(conn, clientNonce[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(serverNonce[:]); err != nil {
		return nil, err
	}
	proof := enhancedMAC(key, "server", clientNonce[:], serverNonce[:], nil)
	if _, err := conn.Write(append(serverNonce[:], proof...)); err != nil {
		return nil, err
	}
	var head [5]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	pathSize, idSize := int(binary.BigEndian.Uint16(head[1:3])), int(binary.BigEndian.Uint16(head[3:5]))
	if head[0] != 1 || pathSize > 4096 || idSize > 1024 {
		return nil, errors.New("invalid enhanced flow identity header")
	}
	body := make([]byte, len(head)+pathSize+idSize)
	copy(body, head[:])
	if _, err := io.ReadFull(conn, body[len(head):]); err != nil {
		return nil, err
	}
	var received [sha256.Size]byte
	if _, err := io.ReadFull(conn, received[:]); err != nil {
		return nil, err
	}
	if !hmac.Equal(received[:], enhancedMAC(key, "client", clientNonce[:], serverNonce[:], body)) {
		return nil, errors.New("enhanced flow authentication failed")
	}
	path, id := string(body[len(head):len(head)+pathSize]), string(body[len(head)+pathSize:])
	if !utf8.ValidString(path) || !utf8.ValidString(id) ||
		strings.IndexFunc(path, unicode.IsControl) >= 0 || strings.IndexFunc(id, unicode.IsControl) >= 0 ||
		(path != "" && !filepath.IsAbs(path)) {
		return nil, errors.New("invalid enhanced flow identity")
	}
	return &enhancedFlowIdentity{
		path: path, signingID: id, udpTag: enhancedMAC(key, "udp", clientNonce[:], serverNonce[:], nil)[:16],
	}, nil
}
