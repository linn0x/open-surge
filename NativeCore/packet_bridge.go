package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

func runPacketBridge(args []string) error {
	f := flag.NewFlagSet("packet-bridge", flag.ContinueOnError)
	path := f.String("socket", "", "running gateway Unix socket")
	fd := f.Int("utun-fd", -1, "dedicated inherited Darwin utun file descriptor")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *path == "" || *fd < 3 {
		return errors.New("packet-bridge requires -socket <Unix socket> and -utun-fd <inherited descriptor >= 3>")
	}
	if err := unix.SetNonblock(*fd, true); err != nil {
		return err
	}
	tunnel := os.NewFile(uintptr(*fd), "inherited-utun")
	if tunnel == nil {
		return errors.New("invalid inherited tunnel descriptor")
	}
	defer tunnel.Close()
	conn, err := net.Dial("unix", *path)
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return bridgePacketIO(ctx, tunnel, conn)
}

// The caller owns the tunnel and all interface/route configuration. Darwin
// prepends a 4-byte big-endian AF value to each datagram.
func bridgePacketIO(ctx context.Context, tunnel *os.File, conn net.Conn) error {
	closeBoth := func() { conn.Close(); tunnel.Close() }
	cancel := context.AfterFunc(ctx, closeBoth)
	defer cancel()
	errs := make(chan error, 2)
	go func() {
		b := make([]byte, 4+65535)
		for {
			n, err := tunnel.Read(b)
			if err != nil {
				errs <- err
				return
			}
			if n < 24 || binary.BigEndian.Uint32(b[:4]) != unix.AF_INET {
				continue
			}
			if _, err = conn.Write(appendFrame(b[4:n])); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		var size [2]byte
		buf := make([]byte, 4+65535)
		binary.BigEndian.PutUint32(buf[:4], unix.AF_INET)
		for {
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				errs <- err
				return
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n < 20 {
				errs <- errors.New("invalid IPv4 frame")
				return
			}
			if _, err := io.ReadFull(conn, buf[4:4+n]); err != nil {
				errs <- err
				return
			}
			if buf[4]>>4 != 4 || int(binary.BigEndian.Uint16(buf[6:8])) != n {
				errs <- errors.New("invalid IPv4 packet")
				return
			}
			written, err := tunnel.Write(buf[:4+n])
			if err != nil {
				errs <- err
				return
			}
			if written != 4+n {
				errs <- io.ErrShortWrite
				return
			}
		}
	}()
	err := <-errs
	closeBoth()
	<-errs
	if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
