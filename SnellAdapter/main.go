// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

	envelope "github.com/missuo/opensnell/components/snell"
	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/snellv4"
	"github.com/sagernet/sing-snell/snellv6"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type options struct {
	Version                                                  int
	PSK, Mode, Obfs, ObfsHost, ObfsURI, Network, Destination string
}

func inherited(fd uintptr) (net.Conn, error) {
	f := os.NewFile(fd, "private-socket")
	defer f.Close()
	return net.FileConn(f)
}

func protocolWithDialer(o options, dialer N.Dialer) (snell.Method, error) {
	switch o.Version {
	case 4, 5:
		mode, err := snell.ParseObfsMode(o.Obfs)
		if err != nil {
			return nil, err
		}
		return snellv4.NewClient(snellv4.ClientOptions{Reuse: dialer != nil, Dialer: dialer, PSK: []byte(o.PSK), ObfsMode: mode, ObfsHost: o.ObfsHost, ObfsURI: o.ObfsURI})
	case 6:
		mode, err := snellv6.ParseMode(o.Mode)
		if err != nil {
			return nil, err
		}
		return snellv6.NewClient(snellv6.ClientOptions{Reuse: dialer != nil, Dialer: dialer, PSK: []byte(o.PSK), Mode: mode})
	default:
		return nil, fmt.Errorf("unsupported Snell version %d", o.Version)
	}
}

func copyStream(dst, src net.Conn, stop func()) {
	if _, err := io.Copy(dst, src); err != nil {
		stop()
		return
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		dst.Close()
	}
}

func run() error {
	settings := bufio.NewReaderSize(os.Stdin, 64<<10)
	line, err := settings.ReadSlice('\n')
	if err != nil {
		return err
	}
	var opt options
	if err = json.Unmarshal(line, &opt); err != nil {
		return err
	}
	if opt.Network == "inbound" {
		return serveListener(settings, opt)
	}
	if opt.Network == "reuse" {
		return serveReusable(settings, opt)
	}
	method, err := protocolWithDialer(opt, nil)
	if err != nil {
		return err
	}
	remote, err := inherited(3)
	if err != nil {
		return err
	}
	defer remote.Close()
	data, err := inherited(4)
	if err != nil {
		return err
	}
	defer data.Close()
	var once sync.Once
	stop := func() { once.Do(func() { remote.Close(); data.Close() }) }
	go func() { io.Copy(io.Discard, settings); stop() }()
	dest := M.ParseSocksaddr(opt.Destination)
	if opt.Network == "quic" {
		if opt.Version != 5 {
			return fmt.Errorf("QUIC Proxy Mode requires Snell v5")
		}
		host, port, err := net.SplitHostPort(opt.Destination)
		if err != nil {
			return err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return err
		}
		fmt.Println("OK")
		var received atomic.Bool
		go func() {
			defer stop()
			for {
				packet, err := readDatagram(data)
				if err != nil {
					return
				}
				if !received.Load() {
					packet, err = envelope.EncodeQUICEnvelope([]byte(opt.PSK), host, uint16(n), packet)
					if err != nil {
						return
					}
				}
				if err := writeDatagram(remote, packet); err != nil {
					return
				}
			}
		}()
		for {
			packet, err := readDatagram(remote)
			if err != nil {
				return nil
			}
			received.Store(true)
			if err := writeDatagram(data, packet); err != nil {
				return nil
			}
		}
	}
	if opt.Network == "udp" {
		packets, err := method.DialPacketConn(remote)
		if err != nil {
			return err
		}
		defer packets.Close()
		fmt.Println("OK")
		go func() {
			defer stop()
			for {
				var header [2]byte
				if _, err := io.ReadFull(data, header[:]); err != nil {
					return
				}
				packet := make([]byte, binary.BigEndian.Uint16(header[:]))
				if _, err := io.ReadFull(data, packet); err != nil {
					return
				}
				if _, err := packets.WriteTo(packet, dest); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 65537)
		for {
			n, _, err := packets.ReadFrom(buf[2:])
			if err != nil {
				return nil
			}
			binary.BigEndian.PutUint16(buf[:2], uint16(n))
			if _, err = data.Write(buf[:2+n]); err != nil {
				return nil
			}
		}
	}
	if opt.Network != "tcp" {
		return fmt.Errorf("unsupported network %s", opt.Network)
	}
	stream, err := method.DialConn(remote, dest)
	if err != nil {
		return err
	}
	defer stream.Close()
	fmt.Println("OK")
	done := make(chan struct{})
	go func() { defer close(done); copyStream(stream, data, stop) }()
	copyStream(data, stream, stop)
	<-done
	return nil
}

func readDatagram(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[:]))
	_, err := io.ReadFull(r, payload)
	return payload, err
}
func writeDatagram(w io.Writer, data []byte) error {
	if len(data) > 65535 {
		return fmt.Errorf("oversized datagram")
	}
	packet := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(data)), uint16(len(data)))
	_, err := w.Write(append(packet, data...))
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Println("ERROR", err)
		os.Exit(1)
	}
}
