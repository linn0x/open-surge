package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	quic "github.com/sagernet/quic-go"
	packetio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/pipe"
	"lukechampine.com/blake3"
)

// One QUIC connection owns one routed flow. Closing it releases the server's
// sockets for the flow, and a new flow always sees current routing and TLS settings.
type tuic4Session struct {
	quic.Connection
	socket net.Conn
	once   sync.Once
}

func (s *tuic4Session) Close() error {
	s.once.Do(func() {
		s.Connection.CloseWithError(0, "")
		s.socket.Close()
	})
	return nil
}

func tuic4Address(dst socksAddr, udp bool) []byte {
	var encoded []byte
	ip := net.ParseIP(dst.host)
	switch {
	case udp && ip.To4() != nil:
		// The v4 reference relay uses a dual-stack IPv6 socket for UDP.
		// A mapped address lets it send to IPv4 targets on BSD and macOS.
		encoded = append([]byte{2}, ip.To16()...)
	case ip.To4() != nil:
		encoded = append([]byte{1}, ip.To4()...)
	case ip != nil:
		encoded = append([]byte{2}, ip.To16()...)
	default:
		encoded = append([]byte{0, byte(len(dst.host))}, dst.host...)
	}
	return binary.BigEndian.AppendUint16(encoded, dst.port)
}

func dialTUIC4(ctx context.Context, network, endpoint string, dst socksAddr, p PolicyConfig, dial streamDial) (net.Conn, error) {
	raw, err := dial(ctx, "udp", endpoint)
	if err != nil {
		return nil, err
	}
	serverName := p.SNI
	if serverName == "" {
		serverName = p.ServerName
	}
	if serverName == "" {
		serverName = p.Server
	}
	protos := p.ALPN
	if len(protos) == 0 {
		protos = []string{"h3"}
	}
	security := &tls.Config{ServerName: serverName, NextProtos: protos, MinVersion: tls.VersionTLS13, InsecureSkipVerify: p.SkipCertVerify}
	conn, err := quic.Dial(ctx, packetio.NewUnbindPacketConn(raw), raw.RemoteAddr(), security, &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second})
	if err != nil {
		raw.Close()
		return nil, err
	}
	session := &tuic4Session{Connection: conn, socket: raw}
	abort := context.AfterFunc(ctx, func() { session.Close() })
	token := blake3.Sum256([]byte(p.Token))
	err = session.sendControl(ctx, append([]byte{4, 0}, token[:]...))
	var ready net.Conn
	if err == nil {
		addr := tuic4Address(dst, network == "udp")
		if network == "tcp" {
			ready, err = session.openTCP(ctx, addr)
		} else {
			u := &tuic4UDP{tuic4Session: session, addr: addr, deadline: pipe.MakeDeadline(), packets: make(chan []byte, 32)}
			if _, err = rand.Read(u.id[:]); err == nil {
				ready = u
				go u.receive()
			}
		}
	}
	if !abort() || err != nil {
		session.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return ready, nil
}

func (s *tuic4Session) sendControl(ctx context.Context, command []byte) error {
	stream, err := s.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		stream.SetWriteDeadline(deadline)
	}
	if _, err = stream.Write(command); err != nil {
		stream.CancelWrite(0)
		return err
	}
	return stream.Close()
}

func (s *tuic4Session) openTCP(ctx context.Context, addr []byte) (net.Conn, error) {
	stream, err := s.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		stream.SetDeadline(deadline)
	}
	if _, err = stream.Write(append([]byte{4, 1}, addr...)); err != nil {
		return nil, err
	}
	var reply [3]byte
	if _, err = io.ReadFull(stream, reply[:]); err != nil {
		return nil, err
	}
	if reply != [3]byte{4, 255, 0} {
		return nil, fmt.Errorf("TUIC v4 CONNECT rejected (%x)", reply)
	}
	stream.SetDeadline(time.Time{})
	return &tuic4Stream{Stream: stream, session: s}, nil
}

type tuic4Stream struct {
	quic.Stream
	session *tuic4Session
}

func (s *tuic4Stream) LocalAddr() net.Addr  { return s.session.LocalAddr() }
func (s *tuic4Stream) RemoteAddr() net.Addr { return s.session.RemoteAddr() }
func (s *tuic4Stream) CloseWrite() error    { return s.Stream.Close() }
func (s *tuic4Stream) Close() error         { s.CancelRead(0); s.Stream.Close(); return s.session.Close() }

type tuic4UDP struct {
	*tuic4Session
	id            [4]byte
	addr          []byte
	packets       chan []byte
	deadline      pipe.Deadline
	writer        sync.Mutex
	writeMu       sync.Mutex
	writeDeadline time.Time
	active        quic.SendStream
}

func (u *tuic4UDP) receive() {
	defer close(u.packets)
	for {
		s, err := u.AcceptUniStream(u.Context())
		if err != nil {
			return
		}
		// Each UDP packet has its own stream; a malformed or abandoned
		// packet must not block the association indefinitely.
		s.SetReadDeadline(time.Now().Add(10 * time.Second))
		packet, err := u.readPacket(s)
		if err != nil {
			s.CancelRead(0)
			continue
		}
		s.CancelRead(0)
		select {
		case u.packets <- packet:
		case <-u.Context().Done():
			return
		}
	}
}

func (u *tuic4UDP) readPacket(r io.Reader) ([]byte, error) {
	var header [9]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if header[0] != 4 || header[1] != 2 || [4]byte(header[2:6]) != u.id {
		return nil, errors.New("invalid TUIC v4 UDP header")
	}
	addressLen := 0
	switch header[8] {
	case 1:
		addressLen = 4
	case 2:
		addressLen = 16
	case 0:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}
		addressLen = int(size[0])
	default:
		return nil, errors.New("invalid TUIC v4 address family")
	}
	if _, err := io.CopyN(io.Discard, r, int64(addressLen+2)); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(header[6:8]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func (u *tuic4UDP) Read(b []byte) (int, error) {
	select {
	case <-u.deadline.Wait():
		return 0, os.ErrDeadlineExceeded
	case packet, ok := <-u.packets:
		if !ok {
			return 0, net.ErrClosed
		}
		return copy(b, packet), nil
	}
}

func (u *tuic4UDP) Write(b []byte) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("datagram exceeds TUIC v4 limit")
	}
	u.writer.Lock()
	defer u.writer.Unlock()
	s, err := u.OpenUniStream()
	if err != nil {
		return 0, err
	}
	u.writeMu.Lock()
	u.active = s
	s.SetWriteDeadline(u.writeDeadline)
	u.writeMu.Unlock()
	defer func() { u.writeMu.Lock(); u.active = nil; u.writeMu.Unlock() }()
	header := append([]byte{4, 2}, u.id[:]...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(b)))
	header = append(header, u.addr...)
	if _, err = s.Write(append(header, b...)); err != nil {
		s.CancelWrite(0)
		return 0, err
	}
	if err = s.Close(); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *tuic4UDP) SetDeadline(t time.Time) error {
	u.SetReadDeadline(t)
	return u.SetWriteDeadline(t)
}
func (u *tuic4UDP) SetReadDeadline(t time.Time) error { u.deadline.Set(t); return nil }
func (u *tuic4UDP) SetWriteDeadline(t time.Time) error {
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	u.writeDeadline = t
	if u.active != nil {
		return u.active.SetWriteDeadline(t)
	}
	return nil
}
