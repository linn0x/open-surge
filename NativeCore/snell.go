package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

func legacyValidate(p PolicyConfig) error {
	switch p.Type {
	case "snell":
		if p.PSK == "" {
			return errors.New("Snell requires a PSK")
		}
		if p.Version < 0 || p.Version > 6 {
			return fmt.Errorf("unsupported Snell version %d", p.Version)
		}
		if p.UDPPort < 0 || p.UDPPort > 65535 {
			return errors.New("invalid Snell UDP port")
		}
		if p.Reuse && (p.Version < 4 || p.DialerProxy != "") {
			return errors.New("Snell cross-flow reuse requires v4–v6 and a direct carrier")
		}
		if p.SnellMode != "" && (p.Version != 6 || (p.SnellMode != "default" && p.SnellMode != "unshaped" && p.SnellMode != "unsafe-raw")) {
			return errors.New("Snell mode requires v6 default, unshaped or unsafe-raw")
		}
		if p.Obfs != "" && (p.Obfs != "http" || p.Version < 4 || p.Version > 5) {
			return errors.New("this adapter supports HTTP obfs on Snell v4 and v5")
		}
	case "tuic":
		if p.Token == "" {
			return errors.New("TUIC v4 requires a token")
		}
	default:
		return fmt.Errorf("unsupported protocol %q", p.Type)
	}
	return nil
}

func legacyDial(ctx context.Context, network, address string, p PolicyConfig, dial streamDial) (net.Conn, error) {
	if err := legacyValidate(p); err != nil {
		return nil, err
	}
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	host, portString, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil || port == 0 || len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid destination %q", address)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	endpoint := net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
	dst := socksAddr{host: host, port: uint16(port)}
	if p.Type == "tuic" {
		return dialTUIC4(ctx, network, endpoint, dst, p, dial)
	}
	if network == "udp" && p.Version < 3 {
		return nil, errors.New("Snell UDP requires version 3")
	}
	if network == "udp" && p.UDPPort != 0 {
		endpoint = net.JoinHostPort(p.Server, strconv.Itoa(p.UDPPort))
	}
	outer := "tcp"
	if p.Version == 5 && network == "udp" && routeProtocol(ctx) == "QUIC" {
		outer = "udp"
		network = "quic"
	}
	if p.Reuse && network == "tcp" {
		pool, _ := ctx.Value(snellPoolKey{}).(*snellPool)
		if pool == nil {
			return nil, errors.New("Snell reusable session needs an active configuration")
		}
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return pool.dial(ctx, filepath.Join(filepath.Dir(exe), "snell-adapter"), address, endpoint, p, dial)
	}
	raw, err := dial(ctx, outer, endpoint)
	if err != nil {
		return nil, err
	}
	if p.Version >= 4 {
		return dialSnellAdapter(ctx, network, address, p, raw)
	}
	version := p.Version
	if version == 0 {
		version = 1
	}
	stream := &snellStream{Conn: raw, version: version, psk: []byte(p.PSK)}
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	stopped := context.AfterFunc(ctx, func() { raw.Close() })
	ready, err := stream.handshake(network, dst)
	if !stopped() || err != nil {
		raw.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return ready, nil
}

const snellMaxRecord = 0x3fff

type snellDirection struct {
	cipher cipher.AEAD
	nonce  [12]byte
}

func (d *snellDirection) init(psk, salt []byte, version int) error {
	key := argon2.IDKey(psk, salt, 3, 8, 1, 32)
	var err error
	if version == 1 {
		d.cipher, err = chacha20poly1305.New(key)
	} else {
		block, e := aes.NewCipher(key[:16])
		if e != nil {
			return e
		}
		d.cipher, err = cipher.NewGCM(block)
	}
	return err
}

func (d *snellDirection) increment() {
	for i := range d.nonce {
		d.nonce[i]++
		if d.nonce[i] != 0 {
			break
		}
	}
}

type snellStream struct {
	net.Conn
	psk             []byte
	version         int
	send, receive   snellDirection
	readMu, writeMu sync.Mutex
	pending         []byte
	eof, finished   bool
}

func (s *snellStream) writeRecord(data []byte) error {
	var wire []byte
	if s.send.cipher == nil {
		wire = make([]byte, 16)
		if _, err := rand.Read(wire); err != nil {
			return err
		}
		if err := s.send.init(s.psk, wire, s.version); err != nil {
			return err
		}
	}
	size := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
	wire = s.send.cipher.Seal(wire, s.send.nonce[:], size, nil)
	s.send.increment()
	if len(data) > 0 {
		wire = s.send.cipher.Seal(wire, s.send.nonce[:], data, nil)
		s.send.increment()
	}
	_, err := s.Conn.Write(wire)
	if err != nil {
		s.Conn.Close()
	}
	return err
}

func (s *snellStream) readRecord() ([]byte, error) {
	if s.eof {
		return nil, io.EOF
	}
	if s.receive.cipher == nil {
		var salt [16]byte
		if _, err := io.ReadFull(s.Conn, salt[:]); err != nil {
			return nil, err
		}
		if err := s.receive.init(s.psk, salt[:], s.version); err != nil {
			return nil, err
		}
	}
	open := func(size int) ([]byte, error) {
		wire := make([]byte, size+s.receive.cipher.Overhead())
		if _, err := io.ReadFull(s.Conn, wire); err != nil {
			return nil, err
		}
		data, err := s.receive.cipher.Open(wire[:0], s.receive.nonce[:], wire, nil)
		s.receive.increment()
		if err != nil {
			s.Conn.Close()
		}
		return data, err
	}
	header, err := open(2)
	if err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header)) & snellMaxRecord
	if size == 0 {
		s.eof = true
		return nil, io.EOF
	}
	return open(size)
}

func (s *snellStream) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if len(s.pending) == 0 {
		data, err := s.readRecord()
		if err != nil {
			return 0, err
		}
		s.pending = data
	}
	n := copy(dst, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *snellStream) Write(data []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.finished {
		return 0, net.ErrClosed
	}
	for sent := 0; sent < len(data); {
		end := min(sent+snellMaxRecord, len(data))
		if err := s.writeRecord(data[sent:end]); err != nil {
			return sent, err
		}
		sent = end
	}
	return len(data), nil
}

func (s *snellStream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.finished {
		return nil
	}
	s.finished = true
	if s.version == 2 {
		return s.writeRecord(nil)
	}
	return halfClose(s.Conn)
}

func (s *snellStream) handshake(network string, dst socksAddr) (net.Conn, error) {
	command := byte(1)
	if s.version == 2 {
		command = 5
	}
	if network == "udp" {
		command = 6
	}
	header := []byte{1, command, 0}
	if network == "tcp" {
		header = append(header, byte(len(dst.host)))
		header = append(header, dst.host...)
		header = binary.BigEndian.AppendUint16(header, dst.port)
	}
	if _, err := s.Write(header); err != nil {
		return nil, err
	}
	var response [1]byte
	if _, err := io.ReadFull(s, response[:]); err != nil {
		return nil, err
	}
	if response[0] != 0 {
		if response[0] != 2 {
			return nil, fmt.Errorf("unknown Snell response %d", response[0])
		}
		var detail [2]byte
		if _, err := io.ReadFull(s, detail[:]); err != nil {
			return nil, err
		}
		message := make([]byte, detail[1])
		if _, err := io.ReadFull(s, message); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("Snell error %d: %s", detail[0], message)
	}
	if network == "tcp" {
		return s, nil
	}
	prefix := []byte{1}
	ip := net.ParseIP(dst.host)
	switch {
	case ip.To4() != nil:
		prefix = append(prefix, 0, 4)
		prefix = append(prefix, ip.To4()...)
	case ip != nil:
		prefix = append(prefix, 0, 6)
		prefix = append(prefix, ip.To16()...)
	default:
		prefix = append(prefix, byte(len(dst.host)))
		prefix = append(prefix, dst.host...)
	}
	return &snellUDP{s, binary.BigEndian.AppendUint16(prefix, dst.port)}, nil
}

type snellUDP struct {
	*snellStream
	prefix []byte
}

func (u *snellUDP) Write(b []byte) (int, error) {
	if len(b)+len(u.prefix) > snellMaxRecord {
		return 0, errors.New("datagram exceeds Snell record limit")
	}
	data := make([]byte, 0, len(u.prefix)+len(b))
	data = append(data, u.prefix...)
	if _, err := u.snellStream.Write(append(data, b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *snellUDP) Read(b []byte) (int, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()
	data, err := u.readRecord()
	if err != nil {
		return 0, err
	}
	n := 7
	if data[0] == 6 {
		n = 19
	} else if data[0] != 4 {
		return 0, errors.New("invalid Snell UDP address family")
	}
	if len(data) < n {
		return 0, io.ErrUnexpectedEOF
	}
	return copy(b, data[n:]), nil
}
