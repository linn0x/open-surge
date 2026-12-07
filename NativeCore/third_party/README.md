# QUIC transport

The quic-go directory contains the dependency source selected by Go's module vendor command from github.com/sagernet/quic-go v0.52.0-beta.1, with its upstream license. Both the TUIC and Hysteria adapters use this transport.

In internal/ackhandler/sent_packet_handler.go, ReceivedAck uses its existing synchronized congestion-controller snapshot for the extended callback. The original type assertion read the shared field while a new congestion controller could be installed during the handshake. TestAdvancedWireRoundTrip exercises this path under the Go race detector.
