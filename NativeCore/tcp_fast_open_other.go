//go:build !darwin || !cgo

package main

import (
	"context"
	"net"
)

// The macOS application builds its native core with cgo. Other targets
// retain their regular dialer, including its normal address racing.
func prepareFastOpen(context.Context, string, int) (net.Conn, error) { return nil, nil }
