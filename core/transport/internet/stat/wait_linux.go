//go:build linux

package stat

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// waitReadable parks in the poller until the socket is readable. It peeks one
// byte with MSG_DONTWAIT, so nothing is consumed, and returns false to the
// poller only on a real EAGAIN, exactly where a read would have parked; any
// other outcome (data, EOF, an error) is left for the caller's Read.
func waitReadable(c syscall.Conn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return nil
	}
	var b [1]byte
	return rc.Read(func(fd uintptr) bool {
		for {
			_, _, err := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			switch err {
			case unix.EINTR:
				continue
			case unix.EAGAIN:
				return false
			}
			return true
		}
	})
}
