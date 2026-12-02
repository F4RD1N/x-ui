//go:build !linux

package stat

func waitReadable(sysConn) error { return nil }
