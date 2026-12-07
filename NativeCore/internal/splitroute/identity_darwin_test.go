//go:build darwin

package splitroute

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixPeerIdentityChecksCurrentCodePIDAndProcessBirth(t *testing.T) {
	dir, e := os.MkdirTemp("", "osuid-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	l, e := net.Listen("unix", filepath.Join(dir, "s"))
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	c, e := net.Dial("unix", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	pid := os.Getpid()
	stamp, e := ProcessBirth(pid)
	if e != nil {
		t.Fatal(e)
	}
	hash, e := CodeHash(pid)
	if e != nil {
		t.Fatal(e)
	}
	if !VerifyPeer(p, os.Getuid(), pid, stamp, hash) || VerifyPeer(p, os.Getuid(), pid, stamp+"0", hash) || VerifyPeer(p, os.Getuid(), pid, stamp, "0000000000000000000000000000000000000000") || VerifyPeer(p, os.Getuid()+1, pid, stamp, hash) {
		t.Fatal("wrong peer verification", stamp, hash)
	}
}
