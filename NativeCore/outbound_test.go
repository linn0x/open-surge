package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTrojanVerifiedTLSAndHandshake(t *testing.T) {
	certFixture := httptest.NewTLSServer(nil)
	cert := certFixture.TLS.Certificates[0]
	certFixture.Close()
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			if e := conn.(*tls.Conn).Handshake(); e != nil {
				conn.Close()
				continue
			}
			defer conn.Close()
			var auth [59]byte
			if _, err = io.ReadFull(conn, auth[:]); err != nil {
				done <- err
				return
			}
			pw := sha256.Sum224([]byte("secret"))
			if string(auth[:56]) != hex.EncodeToString(pw[:]) || string(auth[56:58]) != "\r\n" || auth[58] != 1 {
				done <- errors.New("invalid Trojan header")
				return
			}
			addr, err := wireReadAddress(conn)
			var end [2]byte
			if err != nil || addr.String() != "local.invalid:22" {
				done <- errors.New("invalid target")
				return
			}
			if _, err = io.ReadFull(conn, end[:]); err != nil || string(end[:]) != "\r\n" {
				done <- errors.New("invalid header ending")
				return
			}
			_, err = conn.Write([]byte("hello"))
			done <- err
			return
		}
		done <- errors.New("no authenticated stream")
	}()
	p := PolicyConfig{Name: "test", Type: "trojan", Password: "secret", Server: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{p}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if conn, err := cfg.Dial(ctx, "tcp", "local.invalid:22", p.Name); err == nil {
		conn.Close()
		t.Fatal("untrusted upstream accepted")
	}
	p.SkipCertVerify = true
	cfg = routingFixture(t, map[string]any{"proxies": []PolicyConfig{p}})
	conn, err := cfg.Dial(ctx, "tcp", "local.invalid:22", p.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 5)
	conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err = io.ReadFull(conn, buf)
	if err != nil || string(buf) != "hello" {
		t.FailNow()
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSOCKSUDPOutboundNegotiatesAndClosesAssociation(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		head := make([]byte, 3)
		if _, err = io.ReadFull(c, head); err != nil || !bytes.Equal(head, []byte{5, 1, 2}) {
			done <- errors.New("invalid auth greeting")
			return
		}
		_, _ = c.Write([]byte{5, 2})
		auth := make([]byte, 5)
		if _, err = io.ReadFull(c, auth); err != nil || !bytes.Equal(auth, []byte{1, 1, 'u', 1, 'p'}) {
			done <- errors.New("invalid credentials")
			return
		}
		_, _ = c.Write([]byte{1, 0})
		if _, err = io.ReadFull(c, head); err != nil || !bytes.Equal(head, []byte{5, 3, 0}) {
			done <- errors.New("invalid UDP associate")
			return
		}
		if _, err = wireReadAddress(c); err != nil {
			done <- err
			return
		}
		// All-zero BND.ADDR means use the proxy server address.
		_, _ = c.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, uint16(udp.LocalAddr().(*net.UDPAddr).Port)))
		buf := make([]byte, 1500)
		udp.SetDeadline(time.Now().Add(2 * time.Second))
		n, peer, err := udp.ReadFrom(buf)
		if err != nil {
			done <- err
			return
		}
		if n < 3 || !bytes.Equal(buf[:3], []byte{0, 0, 0}) {
			done <- errors.New("bad UDP framing")
			return
		}
		r := bytes.NewReader(buf[3:n])
		dst, e := wireReadAddress(r)
		if e != nil || dst.String() != "local.invalid:53" || r.Len() != 4 {
			done <- errors.New("bad datagram destination")
			return
		}
		_, err = udp.WriteTo(buf[:n], peer)
		if err != nil {
			done <- err
			return
		}
		if _, err = c.Read(head); err != io.EOF {
			done <- errors.New("UDP control connection not released")
			return
		}
		done <- nil
	}()
	cfg := routingFixture(t, map[string]any{"proxies": []PolicyConfig{{Name: "upstream", Type: "socks5", Username: "u", Password: "p", Server: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, UDP: true}}})
	conn, err := cfg.Dial(context.Background(), "udp", "local.invalid:53", "upstream")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer conn.Close()
	if n, err := conn.Write([]byte("echo")); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "echo" {
		t.Fatal(string(buf[:n]), err)
	}
	conn.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
