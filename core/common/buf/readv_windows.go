package buf

import (
	"syscall"
)

type windowsReader struct {
	bufs []syscall.WSABuf
}

func (r *windowsReader) Init(bs []*Buffer) {
	if r.bufs == nil {
		r.bufs = make([]syscall.WSABuf, 0, len(bs))
	}
	for _, b := range bs {
		r.bufs = append(r.bufs, syscall.WSABuf{Len: uint32(Size), Buf: &b.v[0]})
	}
}

func (r *windowsReader) Clear() {
	for idx := range r.bufs {
		r.bufs[idx].Buf = nil
	}
	r.bufs = r.bufs[:0]
}

func (r *windowsReader) Read(fd uintptr) (int32, error) {
	var nBytes uint32
	var flags uint32
	err := syscall.WSARecv(syscall.Handle(fd), &r.bufs[0], uint32(len(r.bufs)), &nBytes, &flags, nil, nil)
	if err != nil {
		return -1, err
	}
	return int32(nBytes), nil
}

func newMultiReader() multiReader {
	return new(windowsReader)
}

// readvWouldBlock keeps the Windows behaviour as it was: any error waits.
func readvWouldBlock(error) bool { return true }

// readvSingle is false on Windows: WSARecv blocks inside the raw read
// callback, so the one-buffer read stays a Read of the connection, which
// waits on the completion port without holding a thread.
const readvSingle = false
