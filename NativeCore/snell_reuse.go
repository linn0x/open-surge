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
	"sync/atomic"
	"time"
)

type snellPoolKey struct{}
type snellPool struct {
	mu      sync.Mutex
	retired bool
	workers map[string]*snellWorker
}
type snellWorker struct {
	flowPath  string
	stop      func()
	ended     chan struct{}
	leases    int
	idle      *time.Timer
	serial    uint64
	completed sync.Map // flow ID to channel closed after the adapter returns the carrier
}

type snellLease struct {
	net.Conn
	once         sync.Once
	release      func()
	closedByPeer atomic.Bool
	completed    <-chan struct{}
	ended        <-chan struct{}
}

func (c *snellLease) CloseWrite() error { return halfClose(c.Conn) }
func (c *snellLease) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == io.EOF {
		c.closedByPeer.Store(true)
	}
	return n, err
}
func (c *snellLease) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		// A clean close waits for the helper to publish the idle carrier. A local
		// abort must return even if the origin still owes us a reply.
		if c.closedByPeer.Load() {
			timer := time.NewTimer(time.Second)
			select {
			case <-c.completed:
			case <-c.ended:
			case <-timer.C:
			}
			timer.Stop()
		}
		c.release()
	})
	return err
}

// A generation owns one helper per immutable direct-carrier policy. Closing a
// logical flow keeps its authenticated upstream socket available to the helper.
func (p *snellPool) dial(ctx context.Context, path, target, endpoint string, policy PolicyConfig, dial streamDial) (net.Conn, error) {
	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	if p.workers == nil {
		p.workers = make(map[string]*snellWorker)
	}
	worker := p.workers[policy.Name]
	if worker != nil {
		select {
		case <-worker.ended:
			delete(p.workers, policy.Name)
			worker = nil
		default:
		}
	}
	if worker == nil {
		var err error
		worker, err = launchSnellWorker(ctx, path, endpoint, policy, dial)
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
		p.workers[policy.Name] = worker
	}
	if worker.idle != nil {
		worker.idle.Stop()
	}
	worker.serial++
	id := worker.serial
	completed := make(chan struct{})
	worker.completed.Store(id, completed)
	worker.leases++
	p.mu.Unlock()
	release := func() {
		worker.completed.Delete(id)
		p.mu.Lock()
		defer p.mu.Unlock()
		worker.leases--
		if worker.leases > 0 {
			return
		}
		if p.retired || p.workers[policy.Name] != worker {
			worker.stop()
			return
		}
		serial := worker.serial
		worker.idle = time.AfterFunc(30*time.Second, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if worker.leases == 0 && worker.serial == serial && p.workers[policy.Name] == worker {
				delete(p.workers, policy.Name)
				worker.stop()
			}
		})
	}
	c, err := new(net.Dialer).DialContext(ctx, "unix", worker.flowPath)
	if err != nil {
		release()
		return nil, err
	}
	abort := context.AfterFunc(ctx, func() { c.Close() })
	message := binary.BigEndian.AppendUint64(nil, id)
	message = binary.BigEndian.AppendUint16(message, uint16(len(target)))
	_, err = c.Write(append(message, target...))
	var status [1]byte
	if err == nil {
		_, err = io.ReadFull(c, status[:])
		if err == nil && status[0] != 1 {
			err = errors.New("Snell reusable flow rejected")
		}
	}
	if !abort() || err != nil {
		c.Close()
		release()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return &snellLease{Conn: c, release: release, completed: completed, ended: worker.ended}, nil
}
func (p *snellPool) retire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retired = true
	for _, w := range p.workers {
		if w.idle != nil {
			w.idle.Stop()
		}
		if w.leases == 0 {
			w.stop()
		}
	}
	p.workers = nil
}

// The directory is mode 0700. No listener accepts an endpoint parameter from
// the helper: all physical connections use the endpoint selected by the core.
func launchSnellWorker(ctx context.Context, path, endpoint string, policy PolicyConfig, dial streamDial) (*snellWorker, error) {
	dir, err := os.MkdirTemp("/tmp", "os-sn-")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()
	flowPath, wirePath := filepath.Join(dir, "flows"), filepath.Join(dir, "wire")
	flows, err := net.ListenUnix("unix", &net.UnixAddr{Name: flowPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	flows.SetUnlinkOnClose(false)
	defer flows.Close()
	f, err := flows.File()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	wire, err := net.Listen("unix", wirePath)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(life, path)
	cmd.ExtraFiles = []*os.File{f}
	control, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		wire.Close()
		return nil, err
	}
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); control.Close(); wire.Close() }) }
	status, err := cmd.StdoutPipe()
	if err != nil {
		stop()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		stop()
		return nil, err
	}
	abort := context.AfterFunc(ctx, stop)
	err = json.NewEncoder(control).Encode(map[string]any{"Network": "reuse", "PSK": policy.PSK, "Version": policy.Version, "Mode": policy.SnellMode, "Obfs": policy.Obfs, "ObfsHost": policy.ObfsHost, "ObfsURI": policy.ObfsURI, "Destination": wirePath})
	if err == nil {
		var line string
		line, err = bufio.NewReader(io.LimitReader(status, 4096)).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "OK" {
			err = fmt.Errorf("Snell reusable adapter: %s", strings.TrimSpace(line))
		}
	}
	if !abort() || err != nil {
		stop()
		cmd.Wait()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	w := &snellWorker{flowPath: flowPath, stop: stop, ended: make(chan struct{})}
	ok = true
	go func() {
		for {
			local, err := wire.Accept()
			if err != nil {
				return
			}
			go func() {
				defer local.Close()
				local.SetReadDeadline(time.Now().Add(15 * time.Second))
				var op [1]byte
				if _, e := io.ReadFull(local, op[:]); e != nil {
					return
				}
				if op[0] == 2 {
					var id [8]byte
					if _, e := io.ReadFull(local, id[:]); e == nil {
						if ch, ok := w.completed.LoadAndDelete(binary.BigEndian.Uint64(id[:])); ok {
							close(ch.(chan struct{}))
						}
					}
					return
				}
				if op[0] != 1 {
					return
				}
				local.SetReadDeadline(time.Time{})
				setup, done := context.WithTimeout(life, 15*time.Second)
				raw, err := dial(setup, "tcp", endpoint)
				done()
				if err != nil {
					return
				}
				defer raw.Close()
				if _, err = local.Write([]byte{1}); err == nil {
					relay(life, local, local, raw)
				}
			}()
		}
	}()
	go func() { cmd.Wait(); stop(); os.RemoveAll(dir); close(w.ended) }()
	return w, nil
}
