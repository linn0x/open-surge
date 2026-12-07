//go:build !darwin || !cgo

package main

func localProcess(network, source string, port, peer int) string { return "" }
