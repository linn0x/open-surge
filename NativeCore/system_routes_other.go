//go:build !darwin

package main

import (
	"context"
	"errors"
	"net"
)

func scopedSplitCarrier(*net.Interface) splitCarrier {
	return func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("interface-scoped routes require macOS")
	}
}
func adminRoutePeer(net.Conn, string) bool { return false }
func currentCoreBirth() (string, error)    { return "", errors.New("requires macOS") }
