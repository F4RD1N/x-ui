package stat

import (
	"io"
	"net"
	"syscall"
)

type sysConn interface {
	net.Conn
	syscall.Conn
}

// ReadWaiter is a connection that can block until a Read would not block,
// without holding a buffer while it waits. See WaitReadable.
type ReadWaiter interface {
	WaitReadable() error
}

// WaitReadable blocks until a Read on r has something to return (data, EOF,
// an error or a deadline), when r is a connection that can tell without user
// space buffering in the way; for any other reader it returns at once and the
// caller's Read does the waiting as before. The error is a deadline or a
// closed connection, which the caller returns as it would that of its Read.
//
// It lets a reader take its buffer from the pool after the wait instead of
// before it, so that an idle connection does not hold one.
func WaitReadable(r io.Reader) error {
	switch c := r.(type) {
	case *CounterConnection:
		return WaitReadable(c.Connection)
	case ReadWaiter:
		return c.WaitReadable()
	case *net.TCPConn:
		return waitReadable(c)
	case *net.UnixConn:
		return waitReadable(c)
	}
	return nil
}
