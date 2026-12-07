package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// Xray handles only the selected node's wire protocol. The private Unix socket
// carries application streams. Its only egress is a fixed peer reached through
// the CoreConfig dialer, including host overrides and underlying proxy chains.
type xrayWorker struct {
	socket string
	client *vless.Client
	done   chan struct{}
}

func xrayExecutable() (string, error) {
	if override := os.Getenv("OPEN_SURGE_XRAY"); override != "" {
		if !filepath.IsAbs(override) {
			return "", errors.New("OPEN_SURGE_XRAY requires an absolute executable path")
		}
		return override, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(self), "xray"), nil
}

// The lifetime pipe closes even if the core is killed. The supervisor reaps
// the helper and removes its private socket in either shutdown path.
const xraySupervisor = `exec 4<&0
"$1" run -config stdin: <&4 4<&- 3<&- &
child=$!
exec 4<&-
( IFS= read -r ignored <&3; kill "$child" 2>/dev/null ) &
guard=$!
exec 3<&-
wait "$child"
status=$?
kill "$guard" 2>/dev/null
wait "$guard" 2>/dev/null
/bin/rm -f "$2/in"
/bin/rmdir "$2" 2>/dev/null
exit "$status"`

func startXrayWorker(ctx context.Context, p PolicyConfig, dial streamDial) (*xrayWorker, error) {
	const carrierTag = "node-carrier"
	out, err := xrayOutbound(p, carrierTag)
	if err != nil {
		return nil, err
	}
	bin, err := xrayExecutable()
	if err != nil {
		return nil, err
	}
	if info, err := os.Stat(bin); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return nil, errors.New("bundled Xray executable is missing or not executable")
	}
	id, err := uuid.NewV4()
	if err != nil {
		return nil, err
	}
	secret, err := uuid.NewV4()
	if err != nil {
		return nil, err
	}
	client, err := vless.NewClient(id.String(), "", logger.NOP())
	if err != nil {
		return nil, err
	}
	// macOS Unix socket paths are limited to 104 bytes. TMPDIR may itself
	// exceed that limit. MkdirTemp gives this per-worker directory mode 0700.
	dir, err := os.MkdirTemp("/tmp", "opensurge-xray-")
	if err != nil {
		return nil, err
	}
	ownedBySupervisor := false
	defer func() {
		if !ownedBySupervisor {
			_ = os.Remove(dir)
		}
	}()
	w := &xrayWorker{socket: filepath.Join(dir, "in"), client: client, done: make(chan struct{})}
	carrier, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := carrier.Addr().(*net.TCPAddr).Port
	localInbound := map[string]any{
		"listen": w.socket, "protocol": "vless",
		"settings": map[string]any{"decryption": "none", "clients": []any{map[string]string{"id": id.String()}}},
	}
	carrierServer := map[string]any{
		"address": "127.0.0.1", "port": port,
		"users": []any{map[string]string{"user": "core", "pass": secret.String()}},
	}
	carrierOutbound := map[string]any{
		"tag": carrierTag, "protocol": "socks",
		"settings": map[string]any{"servers": []any{carrierServer}},
	}
	config, err := json.Marshal(map[string]any{
		"log":      map[string]string{"loglevel": "none"},
		"inbounds": []any{localInbound}, "outbounds": []any{out, carrierOutbound},
	})
	if err != nil {
		carrier.Close()
		return nil, err
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		carrier.Close()
		return nil, err
	}
	defer reader.Close()
	cmd := exec.Command("/bin/sh", "-c", xraySupervisor, "opensurge-xray", bin, dir)
	cmd.Stdin = bytes.NewReader(config)
	cmd.ExtraFiles = []*os.File{reader}
	if err := cmd.Start(); err != nil {
		writer.Close()
		carrier.Close()
		return nil, err
	}
	ownedBySupervisor = true
	life, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(life, func() { _ = writer.Close(); _ = carrier.Close() })
	go serveXrayCarrier(life, carrier, p, secret.String(), dial)
	go func() {
		_ = cmd.Wait()
		cancel()
		stop()
		_ = writer.Close()
		_ = carrier.Close()
		close(w.done)
	}()
	startup, endStartup := context.WithTimeout(ctx, 10*time.Second)
	defer endStartup()
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		if sock, err := (&net.Dialer{}).DialContext(startup, "unix", w.socket); err == nil {
			sock.Close()
			return w, nil
		}
		select {
		case <-startup.Done():
			cancel()
			<-w.done
			return nil, fmt.Errorf("Xray startup: %w", startup.Err())
		case <-w.done:
			return nil, errors.New("Xray exited before opening its private socket")
		case <-ticker.C:
		}
	}
}

func (w *xrayWorker) open(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	if !dst.IsValid() || dst.Port == 0 || (network != "tcp" && network != "udp") {
		return nil, errors.New("invalid Xray stream destination or network")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", w.socket)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	var stream net.Conn
	if network == "udp" {
		stream, err = w.client.DialPacketConn(conn, dst)
	} else {
		stream, err = w.client.DialConn(conn, dst)
	}
	if !stop() || err != nil {
		conn.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return stream, nil
}

func serveXrayCarrier(ctx context.Context, ln net.Listener, p PolicyConfig, secret string, dial streamDial) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go xrayCarrierStream(ctx, conn, p, secret, dial)
	}
}

func xrayCarrierStream(ctx context.Context, conn net.Conn, p PolicyConfig, secret string, dial streamDial) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{2}) {
		_, _ = conn.Write([]byte{5, 255})
		return
	}
	if _, err := conn.Write([]byte{5, 2}); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 1 {
		return
	}
	user := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, user); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, head[:1]); err != nil {
		return
	}
	pass := make([]byte, int(head[0]))
	if _, err := io.ReadFull(conn, pass); err != nil {
		return
	}
	if string(user) != "core" || subtle.ConstantTimeCompare(pass, []byte(secret)) != 1 {
		_, _ = conn.Write([]byte{1, 1})
		return
	}
	if _, err := conn.Write([]byte{1, 0}); err != nil {
		return
	}
	var request [3]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil || request != [3]byte{5, 1, 0} {
		return
	}
	requested, err := wireReadAddress(conn)
	if err != nil || int(requested.Port) != p.Port || normalizedHost(requested.AddrString()) != normalizedHost(p.Server) {
		_ = socksReply(conn, 2, nil)
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	upstream, err := dial(dialCtx, "tcp", net.JoinHostPort(p.Server, strconv.Itoa(p.Port)))
	cancel()
	if err != nil {
		_ = socksReply(conn, socksError(err), nil)
		return
	}
	defer upstream.Close()
	if socksReply(conn, 0, upstream.LocalAddr()) != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	relay(ctx, conn, conn, upstream)
}
