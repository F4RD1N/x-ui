//go:build !linux

package stat

import "syscall"

func waitReadable(syscall.Conn) error { return nil }
