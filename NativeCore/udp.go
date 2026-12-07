package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	udpIdle              = 2 * time.Minute
	maxUDPFlows          = 128
	maxPendingUDPPackets = 8
)

type udpFlowSlot struct {
	conn    net.Conn
	pending [][]byte
}

// A UDP relay socket belongs to exactly one SOCKS control connection. Packets from
// other clients cannot use its endpoint, and closing the TCP control stops all flows.
func serveUDPAssociation(parent context.Context, control *clientConn, indicated socksAddr, dial routeDial) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	peer := control.RemoteAddr().(*net.TCPAddr).IP
	proposed := net.ParseIP(indicated.host)
	if proposed == nil || (!proposed.IsUnspecified() && !proposed.Equal(peer)) {
		_ = socksReply(control, 2, nil)
		return
	}
	network := "udp4"
	localIP := control.LocalAddr().(*net.TCPAddr).IP
	if localIP.To4() == nil {
		network = "udp6"
	}
	socket, err := net.ListenUDP(network, &net.UDPAddr{IP: localIP})
	if err != nil {
		_ = socksReply(control, 1, nil)
		return
	}
	defer socket.Close()
	if socksReply(control, 0, socket.LocalAddr()) != nil {
		return
	}

	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		_, _ = io.Copy(io.Discard, control)
		cancel()
	}()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close(); _ = control.Close() })
	defer stop()

	var mu sync.Mutex
	flows := make(map[string]*udpFlowSlot)
	var readers sync.WaitGroup
	defer func() {
		cancel()
		_ = socket.Close()
		_ = control.Close()
		readers.Wait()
		<-controlDone
	}()

	buf := make([]byte, 65535)
	var tag []byte
	if original, ok := parent.Value(enhancedFlowKey{}).(*enhancedFlowIdentity); ok {
		tag = original.udpTag
	}
	clientPort := int(indicated.port)
	for {
		n, source, err := socket.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !source.IP.Equal(peer) || (clientPort != 0 && source.Port != clientPort) {
			continue
		}
		packet := buf[:n]
		// Authenticate the enhanced association before pinning its UDP source port.
		if len(tag) > 0 {
			if len(packet) < len(tag) || !hmac.Equal(packet[:len(tag)], tag) {
				continue
			}
			packet = packet[len(tag):]
		}
		if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			continue
		} // FRAG > 0 is unsupported.
		frame := bytes.NewReader(packet[4:])
		target, err := readSocksAddr(frame, packet[3])
		if err != nil || target.port == 0 {
			continue
		}
		if clientPort == 0 {
			clientPort = source.Port
		}
		key := target.String()
		payload := packet[len(packet)-frame.Len():]

		mu.Lock()
		slot := flows[key]
		if slot != nil {
			if slot.conn != nil {
				conn := slot.conn
				mu.Unlock()
				_ = conn.SetDeadline(time.Now().Add(udpIdle))
				// A datagram may have an empty payload. Preserve its message boundary.
				if _, err = conn.Write(payload); err != nil {
					_ = conn.Close()
				}
				continue
			}
			if len(slot.pending) < maxPendingUDPPackets {
				slot.pending = append(slot.pending, slices.Clone(payload))
			}
			mu.Unlock()
			continue
		}
		if len(flows) >= maxUDPFlows {
			mu.Unlock()
			continue
		}
		first := slices.Clone(payload)
		slot = &udpFlowSlot{pending: [][]byte{first}}
		flows[key] = slot
		readers.Add(1)
		mu.Unlock()

		dst := &net.UDPAddr{IP: slices.Clone(source.IP), Port: source.Port, Zone: source.Zone}
		header := target.appendTo(append(slices.Clone(tag), 0, 0, 0))
		go func(key string, slot *udpFlowSlot, protoPayload []byte, dst *net.UDPAddr, header []byte) {
			defer readers.Done()
			defer func() {
				mu.Lock()
				delete(flows, key)
				mu.Unlock()
			}()
			dialCtx, stopDial := context.WithTimeout(ctx, 10*time.Second)
			conn, err := dial(withRouteProtocol(dialCtx, identifyDatagram(protoPayload)), "udp", key, dst.String())
			stopDial()
			if err != nil {
				return
			}

			// The receive loop can be inside an upstream Write when the TCP
			// control closes. Interrupt it independently of that loop's cleanup.
			stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stopConn()
			flushed := make(chan struct{})
			go func() {
				defer close(flushed)
				for {
					mu.Lock()
					queued := slot.pending
					slot.pending = nil
					if len(queued) == 0 {
						// All older datagrams have been written. Subsequent writes
						// may now borrow the receive buffer directly.
						slot.conn = conn
						mu.Unlock()
						return
					}
					mu.Unlock()
					_ = conn.SetWriteDeadline(time.Now().Add(udpIdle))
					for _, pkt := range queued {
						if _, err := conn.Write(pkt); err != nil {
							_ = conn.Close()
							return
						}
					}
				}
			}()
			defer func() { _ = conn.Close(); <-flushed }()

			// Read the whole upstream datagram even when the reply needs identity
			// and address headers. An oversized packet must not become a valid prefix.
			packet := make([]byte, 65535+len(header))
			copy(packet, header)
			for {
				_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
				count, err := conn.Read(packet[len(header):])
				if err != nil {
					return
				}
				_, err = socket.WriteToUDP(packet[:len(header)+count], dst)
				if err != nil {
					return
				}
			}
		}(key, slot, first, dst, header)
	}
}
