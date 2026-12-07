package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestSnellInbound(t *testing.T) {
	for _, version := range []int{1, 6} {
		name := "v1"
		if version == 6 {
			name = "v6"
		}
		t.Run(name, func(t *testing.T) {
			helper := os.Getenv("OPEN_SURGE_SNELL_HELPER")
			if version == 6 && helper == "" {
				t.Skip("provide built snell-adapter path")
			}
			cfg := routingFixture(t, nil)
			rt, err := newRuntime(cfg, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close()
			mixed, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go serveMixed(ctx, mixed, rt.Dial)
			l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			cfg.SnellServer = snellInbound{Interface: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, PSK: "test-snell-inbound-key", Version: version}
			serverDone := make(chan error, 1)
			go func() {
				if version == 6 {
					serverDone <- serveSnell6(ctx, l, cfg, mixed.Addr(), helper)
				} else {
					serverDone <- serveSnell(ctx, l, cfg, rt, mixed.Addr())
				}
			}()
			defer func() {
				cancel()
				select {
				case err := <-serverDone:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(3 * time.Second):
					t.Error("inbound failed to stop")
				}
			}()
			p := PolicyConfig{Type: "snell", Server: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, PSK: cfg.SnellServer.PSK, Version: version}
			networks := []string{"tcp"}
			if version == 6 {
				networks = append(networks, "udp")
			}
			for _, network := range networks {
				t.Run(network, func(t *testing.T) {
					var target string
					if network == "tcp" {
						target = forwardEcho(t, "A")
					} else {
						udp, err := net.ListenPacket("udp", "127.0.0.1:0")
						if err != nil {
							t.Fatal(err)
						}
						defer udp.Close()
						target = udp.LocalAddr().String()
						go func() {
							buf := make([]byte, 2048)
							for {
								n, a, e := udp.ReadFrom(buf)
								if e != nil {
									return
								}
								udp.WriteTo(buf[:n], a)
							}
						}()
					}
					var flow net.Conn
					var e error
					if version == 6 {
						raw, err := net.Dial("tcp", l.Addr().String())
						if err != nil {
							t.Fatal(err)
						}
						flow, e = startSnellAdapter(ctx, helper, network, target, p, raw)
					} else {
						flow, e = legacyDial(ctx, network, target, p, (&net.Dialer{}).DialContext)
					}
					if e != nil {
						t.Fatal(e)
					}
					defer flow.Close()
					flow.SetDeadline(time.Now().Add(4 * time.Second))
					if network == "tcp" {
						if got := string(exact(t, flow, 1)); got != "A" {
							t.Fatalf("unexpected greeting %q", got)
						}
						mustWrite(t, flow, []byte("OK"))
						flow.(interface{ CloseWrite() error }).CloseWrite()
						got, e := io.ReadAll(flow)
						if e != nil || string(got) != "OK" {
							t.Fatalf("TCP half close %q, %v", got, e)
						}
					} else {
						for i := 0; i < 2; i++ {
							data := bytes.Repeat([]byte("d"), 1000)
							mustWrite(t, flow, data)
							if !bytes.Equal(exact(t, flow, len(data)), data) {
								t.Fatal("UDP echo mismatch")
							}
						}
					}
				})
			}
		})
	}
}
