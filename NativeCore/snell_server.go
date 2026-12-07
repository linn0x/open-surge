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
	"strconv"
	"strings"
	"sync"
	"time"
)

type snellInbound struct {
	Interface, PSK, Mode string
	Port, Version        int
}

func (s snellInbound) address() string {
	if s.Port == 0 {
		return ""
	}
	return net.JoinHostPort(s.Interface, strconv.Itoa(s.Port))
}
func (c *CoreConfig) validateSnellServer() error {
	s := &c.SnellServer
	if *s == (snellInbound{}) {
		return nil
	}
	if s.Version == 0 {
		s.Version = 1
	}
	if s.Interface == "" {
		s.Interface = "127.0.0.1"
	}
	if net.ParseIP(s.Interface) == nil || s.Port < 1 || s.Port > 65535 || s.PSK == "" {
		return errors.New("Snell Server requires interface, port and PSK")
	}
	if s.Version != 1 && s.Version != 6 {
		return errors.New("Snell Server version must be 1 or 6")
	}
	if s.Version == 6 && (len(s.PSK) < 12 || len(s.PSK) > 255) {
		return errors.New("Snell v6 server PSK must be 12–255 bytes")
	}
	if s.Mode != "" && (s.Version != 6 || s.Mode != "default" && s.Mode != "unshaped" && s.Mode != "unsafe-raw") {
		return errors.New("invalid Snell Server mode")
	}
	return nil
}

func serveSnell6(ctx context.Context, l *net.TCPListener, cfg *CoreConfig, mixed net.Addr, helper string) error {
	f, err := l.File()
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.CommandContext(ctx, helper)
	cmd.ExtraFiles = []*os.File{f}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	req := map[string]any{"Network": "inbound", "PSK": cfg.SnellServer.PSK, "Mode": cfg.SnellServer.Mode, "Version": 6, "Destination": mixed.String()}
	if err = json.NewEncoder(in).Encode(req); err == nil {
		var line string
		line, err = bufio.NewReader(io.LimitReader(out, 4096)).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "OK" {
			err = fmt.Errorf("Snell server: %s", strings.TrimSpace(line))
		}
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return err
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return err
}
func serveSnell(ctx context.Context, l *net.TCPListener, cfg *CoreConfig, rt *Runtime, mixed net.Addr) error {
	if cfg.SnellServer.Version == 6 {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return serveSnell6(ctx, l, cfg, mixed, filepath.Join(filepath.Dir(exe), "snell-adapter"))
	}
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			abort := context.AfterFunc(ctx, func() { c.Close() })
			defer abort()
			serveSnell1(ctx, c, cfg.SnellServer.PSK, rt)
		}()
	}
}
func serveSnell1(ctx context.Context, raw net.Conn, psk string, rt *Runtime) {
	s := &snellStream{Conn: raw, psk: []byte(psk), version: 1}
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	var head [3]byte
	if _, err := io.ReadFull(s, head[:]); err != nil || head[0] != 1 {
		return
	}
	if _, err := io.CopyN(io.Discard, s, int64(head[2])); err != nil {
		return
	}
	if head[1] == 0 {
		s.Write([]byte{1})
		return
	}
	if head[1] != 1 {
		return
	}
	var size [1]byte
	if _, err := io.ReadFull(s, size[:]); err != nil || size[0] == 0 {
		return
	}
	fields := make([]byte, int(size[0])+2)
	if _, err := io.ReadFull(s, fields); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(fields[len(fields)-2:])
	dst := net.JoinHostPort(string(fields[:len(fields)-2]), strconv.Itoa(int(port)))
	setup, cancel := context.WithTimeout(context.WithValue(ctx, inboundKey{}, "Snell"), 15*time.Second)
	up, err := rt.Dial(withRouteProtocol(setup, "TCP"), "tcp", dst, raw.RemoteAddr().String())
	cancel()
	if err != nil {
		s.Write(append([]byte{2, 1, 13}, "target failed"...))
		return
	}
	defer up.Close()
	if _, err = s.Write([]byte{0}); err != nil {
		return
	}
	raw.SetDeadline(time.Time{})
	relay(ctx, s, s, up)
}
