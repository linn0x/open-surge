package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"time"
)

// Only the authenticated transparent TCP client can enter this path. Bound
// both total bytes and wall time, including when the server speaks first.
const enhancedHelloLimit = 32 << 10
const enhancedHelloTimeout = 200 * time.Millisecond

var errHelloInspectionDone = errors.New("finished inspecting TLS ClientHello")

type helloInspectionConn struct {
	net.Conn
	input io.Reader
}

func (c helloInspectionConn) Read(p []byte) (int, error) { return c.input.Read(p) }

// Never send a TLS handshake or an alert to the original client.
func (c helloInspectionConn) Write([]byte) (int, error) { return 0, errHelloInspectionDone }

func inspectEnhancedHello(client *clientConn) (string, io.Reader) {
	if err := client.SetReadDeadline(time.Now().Add(enhancedHelloTimeout)); err != nil {
		return "", client
	}
	defer client.SetReadDeadline(time.Time{})
	if first, err := client.firstByte(); err != nil || first != 0x16 {
		return "", client
	}
	var prefix bytes.Buffer
	var name string
	input := io.TeeReader(io.LimitReader(client, enhancedHelloLimit), &prefix)
	// crypto/tls validates the ClientHello and reassembles fragmented records.
	// Stop before any certificate, key exchange or application data processing.
	parser := tls.Server(helloInspectionConn{client, input}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			// An ECH outer name can identify a different site on the same CDN.
			if !slices.Contains(hello.Extensions, uint16(0xfe0d)) {
				name = enhancedDNSName(hello.ServerName)
			}
			return nil, errHelloInspectionDone
		},
	})
	_ = parser.Handshake()
	// Replay every byte consumed, including on EOF, timeout or parse failure.
	return name, struct{ io.Reader }{io.MultiReader(&prefix, client)}
}
