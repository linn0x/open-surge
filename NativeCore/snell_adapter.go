package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Only socket endpoints are inherited by the optional adapter. The parent
// retains authority over routing, DNS and the lifetime of the remote connection.
func snellSocketPair() (net.Conn, *os.File, error) {
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		syscall.ForkLock.RUnlock()
		return nil, nil, err
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	syscall.ForkLock.RUnlock()
	f := os.NewFile(uintptr(fds[0]), "parent-snell")
	child := os.NewFile(uintptr(fds[1]), "child-snell")
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		child.Close()
		return nil, nil, err
	}
	return conn, child, nil
}

type snellAdapterFlow struct {
	net.Conn
	upstream net.Conn
	stop     func()
	ended    chan struct{}
	once     sync.Once
}

func (s *snellAdapterFlow) CloseWrite() error    { return halfClose(s.Conn) }
func (s *snellAdapterFlow) Close() error         { s.once.Do(func() { s.stop(); <-s.ended }); return nil }
func (s *snellAdapterFlow) RemoteAddr() net.Addr { return s.upstream.RemoteAddr() }
func (s *snellAdapterFlow) LocalAddr() net.Addr  { return s.upstream.LocalAddr() }

type snellAdapterPackets struct {
	*snellAdapterFlow
	read, write sync.Mutex
}

func (p *snellAdapterPackets) Read(b []byte) (int, error) {
	p.read.Lock()
	defer p.read.Unlock()
	var header [2]byte
	if _, err := io.ReadFull(p.Conn, header[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(header[:]))
	n, err := io.ReadFull(p.Conn, b[:min(len(b), size)])
	if err == nil && size > n {
		_, err = io.CopyN(io.Discard, p.Conn, int64(size-n))
	}
	return n, err
}
func (p *snellAdapterPackets) Write(b []byte) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("oversized Snell datagram")
	}
	p.write.Lock()
	defer p.write.Unlock()
	packet := binary.BigEndian.AppendUint16(make([]byte, 0, len(b)+2), uint16(len(b)))
	if _, err := p.Conn.Write(append(packet, b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func dialSnellAdapter(ctx context.Context, network, address string, p PolicyConfig, raw net.Conn) (net.Conn, error) {
	exe, err := os.Executable()
	if err != nil {
		raw.Close()
		return nil, err
	}
	return startSnellAdapter(ctx, filepath.Join(filepath.Dir(exe), "snell-adapter"), network, address, p, raw)
}

func startSnellAdapter(ctx context.Context, path, network, address string, p PolicyConfig, raw net.Conn) (net.Conn, error) {
	parentWire, childWire, err := snellSocketPair()
	if err != nil {
		raw.Close()
		return nil, err
	}
	defer childWire.Close()
	local, childData, err := snellSocketPair()
	if err != nil {
		raw.Close()
		parentWire.Close()
		return nil, err
	}
	defer childData.Close()
	life, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(life, path)
	cmd.ExtraFiles = []*os.File{childWire, childData}
	control, err := cmd.StdinPipe()
	stop := func() {
		cancel()
		local.Close()
		parentWire.Close()
		raw.Close()
		if control != nil {
			control.Close()
		}
	}
	if err != nil {
		stop()
		return nil, err
	}
	status, err := cmd.StdoutPipe()
	if err != nil {
		stop()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		stop()
		return nil, fmt.Errorf("start Snell v%d adapter: %w", p.Version, err)
	}
	ended := make(chan struct{})
	result := &snellAdapterFlow{Conn: local, upstream: raw, stop: stop, ended: ended}
	if network == "quic" {
		go relaySnellDatagrams(parentWire, raw)
	} else {
		go func() { relay(life, parentWire, parentWire, raw) }()
	}
	watch := context.AfterFunc(ctx, stop)
	defer watch()
	request := map[string]any{"Version": p.Version, "PSK": p.PSK, "Mode": p.SnellMode, "Obfs": p.Obfs, "ObfsHost": p.ObfsHost, "ObfsURI": p.ObfsURI, "Network": network, "Destination": address}
	if err = json.NewEncoder(control).Encode(request); err == nil {
		var line string
		line, err = bufio.NewReader(io.LimitReader(status, 4096)).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "OK" {
			err = fmt.Errorf("Snell adapter: %s", strings.TrimSpace(line))
		}
	}
	// Read the setup status before Wait closes its pipe.
	go func() { cmd.Wait(); control.Close(); parentWire.Close(); raw.Close(); close(ended) }()
	if !watch() || err != nil {
		result.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	if network == "udp" || network == "quic" {
		return &snellAdapterPackets{snellAdapterFlow: result}, nil
	}
	return result, nil
}

func relaySnellDatagrams(wire, up net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer up.Close()
		defer wire.Close()
		var header [2]byte
		buf := make([]byte, 65535)
		for {
			if _, err := io.ReadFull(wire, header[:]); err != nil {
				return
			}
			p := buf[:binary.BigEndian.Uint16(header[:])]
			if _, err := io.ReadFull(wire, p); err != nil {
				return
			}
			if _, err := up.Write(p); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65537)
	for {
		n, err := up.Read(buf[2:])
		if err != nil {
			break
		}
		binary.BigEndian.PutUint16(buf[:2], uint16(n))
		if _, err = wire.Write(buf[:2+n]); err != nil {
			break
		}
	}
	wire.Close()
	up.Close()
	<-done
}
