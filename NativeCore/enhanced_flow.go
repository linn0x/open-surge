package main

import (
	"context"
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
	"golang.org/x/net/idna"
)

const enhancedSOCKSMethod byte = 0x80
const enhancedHostnameMethod byte = 0x81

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
	hostname  string
	udpTag    []byte
}

type routeHostnameKey struct{}
type routeSNIKey struct{}

func withRouteHostname(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, routeHostnameKey{}, name)
}

func routeHostname(ctx context.Context) string {
	name, _ := ctx.Value(routeHostnameKey{}).(string)
	return name
}

func withRouteSNI(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, routeSNIKey{}, name)
}

func routeSNI(ctx context.Context) string {
	name, _ := ctx.Value(routeSNIKey{}).(string)
	return name
}

// An IP literal or malformed string supplies no additional routing evidence.
func enhancedDNSName(value string) string {
	for i := range len(value) {
		if value[i] >= utf8.RuneSelf {
			return ""
		}
	}
	host := normalizedHost(value)
	if len(host) == 0 || len(host) > 253 || net.ParseIP(host) != nil {
		return ""
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	return host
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
func authenticateEnhancedFlow(conn net.Conn, key []byte, method byte) (*enhancedFlowIdentity, error) {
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
	version := byte(1)
	if method == enhancedHostnameMethod {
		version = 2
	}
	if head[0] != version || pathSize > 4096 || idSize > 1024 {
		return nil, errors.New("invalid enhanced flow identity header")
	}
	body := make([]byte, len(head)+pathSize+idSize)
	copy(body, head[:])
	if _, err := io.ReadFull(conn, body[len(head):]); err != nil {
		return nil, err
	}
	path, id := string(body[len(head):len(head)+pathSize]), string(body[len(head)+pathSize:])
	var hostname string
	if version == 2 {
		// V2 adds one length-prefixed DNS name to the authenticated transcript.
		var size [1]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		name := make([]byte, size[0])
		if _, err := io.ReadFull(conn, name); err != nil {
			return nil, err
		}
		body = append(append(body, size[0]), name...)
		hostname = systemDNSName(string(name))
	}
	var received [sha256.Size]byte
	if _, err := io.ReadFull(conn, received[:]); err != nil {
		return nil, err
	}
	if !hmac.Equal(received[:], enhancedMAC(key, "client", clientNonce[:], serverNonce[:], body)) {
		return nil, errors.New("enhanced flow authentication failed")
	}
	if !utf8.ValidString(path) || !utf8.ValidString(id) ||
		strings.IndexFunc(path, unicode.IsControl) >= 0 || strings.IndexFunc(id, unicode.IsControl) >= 0 ||
		(path != "" && !filepath.IsAbs(path)) {
		return nil, errors.New("invalid enhanced flow identity")
	}
	return &enhancedFlowIdentity{
		path: path, signingID: id, hostname: hostname,
		udpTag: enhancedMAC(key, "udp", clientNonce[:], serverNonce[:], nil)[:16],
	}, nil
}

// Convert Unicode application metadata to the A-label used by DNS rules.
// Keep the wire DNS and TLS parsers strict.
func systemDNSName(name string) string {
	if len(name) > 1024 {
		return ""
	}
	for i := range len(name) {
		if name[i] >= utf8.RuneSelf {
			ascii, err := idna.Lookup.ToASCII(name)
			if err != nil {
				return ""
			}
			name = ascii
			break
		}
	}
	return enhancedDNSName(name)
}
