//go:build darwin && cgo

package main

/*
#include <sys/socket.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>

// The iovec, byte count and connection ID must all be NULL to defer the SYN
// until the first read/write. The x/sys Connectx wrapper always passes a
// byte-count pointer and therefore cannot express this form of connectx(2).
static int prepare_fast_open(int fd, void *ip, int v6, unsigned short port, unsigned int scope, unsigned int iface) {
	struct sockaddr_in sin = { .sin_len = sizeof(sin), .sin_family = AF_INET, .sin_port = htons(port) };
	struct sockaddr_in6 sin6 = { .sin6_len = sizeof(sin6), .sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_scope_id = scope };
	sa_endpoints_t ep = { .sae_srcif = iface };
	if (v6) {
		memcpy(&sin6.sin6_addr, ip, sizeof(sin6.sin6_addr));
		ep.sae_dstaddr = (struct sockaddr *)&sin6;
		ep.sae_dstaddrlen = sizeof(sin6);
	} else {
		memcpy(&sin.sin_addr, ip, sizeof(sin.sin_addr));
		ep.sae_dstaddr = (struct sockaddr *)&sin;
		ep.sae_dstaddrlen = sizeof(sin);
	}
	if (connectx(fd, &ep, SAE_ASSOCID_ANY, CONNECT_RESUME_ON_READ_WRITE | CONNECT_DATA_IDEMPOTENT, NULL, 0, NULL, NULL) < 0)
		return errno;
	return 0;
}
*/
import "C"

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The result of connectx with RESUME_ON_READ_WRITE is a prepared socket. Its
// first protocol write can travel in the SYN. A peer that does not negotiate
// TFO still receives that write through Darwin's ordinary TCP handshake.
func prepareFastOpen(ctx context.Context, address string, iface int) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	ip := target.Addr().Unmap()
	domain := unix.AF_INET
	v6, scope := 0, 0
	if ip.Is6() {
		v6, domain = 1, unix.AF_INET6
		if zone := ip.Zone(); zone != "" {
			scope, err = strconv.Atoi(zone)
			if err != nil {
				nic, err := net.InterfaceByName(zone)
				if err != nil {
					return nil, err
				}
				scope = nic.Index
			}
		}
	}
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(domain, unix.SOCK_STREAM, unix.IPPROTO_TCP)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	file := os.NewFile(uintptr(fd), "TCP Fast Open")
	defer file.Close()
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, os.NewSyscallError("setnonblock", err)
	}
	b := ip.AsSlice()
	if rc := C.prepare_fast_open(C.int(fd), unsafe.Pointer(&b[0]), C.int(v6), C.ushort(target.Port()), C.uint(scope), C.uint(iface)); rc != 0 {
		err := syscall.Errno(rc)
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ENOPROTOOPT) {
			// No SYN or data was sent. The caller can use its original dialer.
			return nil, nil
		}
		return nil, os.NewSyscallError("connectx", err)
	}
	duplicate, err := net.FileConn(file)
	if err != nil {
		return nil, err
	}
	tcp := duplicate.(*net.TCPConn)
	_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	c := &fastOpenTCP{Conn: tcp, remote: net.TCPAddrFromAddrPort(target), firstIO: make(chan struct{})}
	// Bound the first handshake even when the protocol's own timeout is longer.
	deadline := time.Now().Add(carrierDialTimeout(ctx))
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.timer = time.AfterFunc(time.Until(deadline), func() {
		// A read-first protocol may already be connected and just waiting for
		// its peer's greeting. Its subsequent reads use normal stream deadlines.
		raw, err := tcp.SyscallConn()
		if err == nil {
			var connected bool
			_ = raw.Control(func(fd uintptr) { _, err := unix.Getpeername(int(fd)); connected = err == nil })
			if connected {
				return
			}
		}
		_ = tcp.Close()
		c.releaseRelay()
	})
	return c, nil
}

type fastOpenTCP struct {
	net.Conn
	remote       *net.TCPAddr
	timer        *time.Timer
	once         sync.Once
	handshakeErr error
	firstIO      chan struct{}
	releaseOnce  sync.Once
}

func (c *fastOpenTCP) RemoteAddr() net.Addr { return c.remote }

// Expose only the descriptor and half-close operations needed by the core.
// Embedding *net.TCPConn would let io.Copy bypass the first-write handshake.
func (c *fastOpenTCP) SyscallConn() (syscall.RawConn, error) {
	return c.Conn.(*net.TCPConn).SyscallConn()
}
func (c *fastOpenTCP) releaseRelay()         { c.releaseOnce.Do(func() { close(c.firstIO) }) }
func (c *fastOpenTCP) waitForFastOpenWrite() { <-c.firstIO }

func (c *fastOpenTCP) CloseWrite() error {
	defer c.releaseRelay()
	return c.Conn.(*net.TCPConn).CloseWrite()
}

func (c *fastOpenTCP) Close() error {
	c.timer.Stop()
	defer c.releaseRelay()
	return c.Conn.Close()
}

func (c *fastOpenTCP) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n != 0 || err != nil {
		defer c.releaseRelay()
	}
	if err != nil || n == 0 {
		return n, err
	}
	// write(2) can queue SYN data before a refusal is known. Complete the
	// handshake before reporting a successful proxy connection to its caller.
	c.once.Do(func() {
		defer c.timer.Stop()
		raw, err := c.SyscallConn()
		if err != nil {
			c.handshakeErr = err
			return
		}
		err = raw.Write(func(fd uintptr) bool {
			value, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
			if err != nil {
				c.handshakeErr = err
				return true
			}
			if value != 0 {
				c.handshakeErr = syscall.Errno(value)
				return true
			}
			_, err = unix.Getpeername(int(fd))
			if errors.Is(err, unix.ENOTCONN) {
				return false
			}
			c.handshakeErr = err
			return true
		})
		if err != nil {
			c.handshakeErr = err
		}
	})
	return n, c.handshakeErr
}
