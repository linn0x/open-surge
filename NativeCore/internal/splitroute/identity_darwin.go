//go:build darwin

package splitroute

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

func ProcessBirth(pid int) (string, error) {
	k, e := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if e != nil {
		return "", e
	}
	if k.Proc.P_pid != int32(pid) {
		return "", errors.New("process identity changed")
	}
	t := k.Proc.P_starttime
	return fmt.Sprintf("%d.%06d", t.Sec, t.Usec), nil
}
func CodeHash(pid int) (string, error) {
	var cd [20]byte
	_, _, e := unix.Syscall6(unix.SYS_CSOPS, uintptr(pid), 5, uintptr(unsafe.Pointer(&cd[0])), uintptr(len(cd)), 0, 0)
	if e != 0 {
		return "", e
	}
	return hex.EncodeToString(cd[:]), nil
}
func VerifyPeer(c net.Conn, uid, pid int, birth, cdhash string) bool {
	u, ok := c.(*net.UnixConn)
	if !ok || len(cdhash) != 40 {
		return false
	}
	raw, e := u.SyscallConn()
	if e != nil {
		return false
	}
	good := false
	e = raw.Control(func(fd uintptr) {
		creds, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil || int(creds.Uid) != uid {
			return
		}
		actual, err := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		if err != nil || actual <= 0 || (pid > 0 && actual != pid) {
			return
		}
		if birth != "" {
			v, e := ProcessBirth(actual)
			if e != nil || v != birth {
				return
			}
		}
		v, e := CodeHash(actual)
		good = e == nil && v == cdhash
	})
	return e == nil && good
}
