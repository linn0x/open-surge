//go:build !darwin

package main

import "net"

func smartLossPenalty(net.Conn) float64 { return 0 }
