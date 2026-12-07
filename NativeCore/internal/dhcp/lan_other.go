//go:build !darwin

package dhcp

import "errors"

func StartLAN(dir string, p Policy, c LANConfig) (*Server, error) {
	return nil, errors.New("interface-bound DHCP requires macOS")
}
