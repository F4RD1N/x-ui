//go:build !wasm && !openbsd
// +build !wasm,!openbsd

package buf

import (
	"io"
	"os"
	"syscall"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/features/stats"
)

type allocStrategy struct {
	current uint32
}

func (s *allocStrategy) Current() uint32 {
	return s.current
}

func (s *allocStrategy) Adjust(n uint32) {
	if n >= s.current {
		s.current *= 2
	} else {
		s.current = n
	}

	if s.current > 8 {
		s.current = 8
	}

	if s.current == 0 {
		s.current = 1
	}
}

func (s *allocStrategy) Alloc() []*Buffer {
	bs := make([]*Buffer, s.current)
	for i := range bs {
		bs[i] = New()
	}
	return bs
}

type multiReader interface {
	Init([]*Buffer)
	Read(fd uintptr) (int32, error)
	Clear()
}

// ReadVReader is a Reader that uses readv(2) syscall to read data.
type ReadVReader struct {
	io.Reader
	rawConn syscall.RawConn
	mr      multiReader
	alloc   allocStrategy
	counter stats.Counter
}

// NewReadVReader creates a new ReadVReader.
func NewReadVReader(reader io.Reader, rawConn syscall.RawConn, counter stats.Counter) *ReadVReader {
	return &ReadVReader{
		Reader:  reader,
		rawConn: rawConn,
		alloc: allocStrategy{
			current: 1,
		},
		mr:      newMultiReader(),
		counter: counter,
	}
}

// readMulti reads with readv(2). The buffers are taken from the pool only
// once the socket has data: an attempt that finds nothing to read gives
// them back before the reader parks in the poller, so a connection that sits
// idle holds no buffer while it waits. The syscalls made are the same as
// before; only the moment the buffers are taken moves.
func (r *ReadVReader) readMulti() (MultiBuffer, error) {
	var bs []*Buffer
	var nBytes int32
	var readErr error
	err := r.rawConn.Read(func(fd uintptr) bool {
		bs = r.alloc.Alloc()
		r.mr.Init(bs)
		n, e := r.mr.Read(fd)
		r.mr.Clear()
		if e != nil {
			ReleaseMulti(MultiBuffer(bs))
			bs = nil
			if readvWouldBlock(e) {
				return false
			}
			// A reset or other error ends the read: waiting for the poller
			// again would park forever, the error having been consumed.
			readErr = os.NewSyscallError("readv", e)
			return true
		}

		nBytes = n
		return true
	})
	if err == nil {
		err = readErr
	}

	if err != nil {
		ReleaseMulti(MultiBuffer(bs))
		return nil, err
	}

	if nBytes == 0 {
		ReleaseMulti(MultiBuffer(bs))
		return nil, io.EOF
	}

	nBuf := 0
	for nBuf < len(bs) {
		if nBytes <= 0 {
			break
		}
		end := nBytes
		if end > Size {
			end = Size
		}
		bs[nBuf].end = end
		nBytes -= end
		nBuf++
	}

	for i := nBuf; i < len(bs); i++ {
		bs[i].Release()
		bs[i] = nil
	}

	return MultiBuffer(bs[:nBuf]), nil
}

// ReadMultiBuffer implements Reader.
func (r *ReadVReader) ReadMultiBuffer() (MultiBuffer, error) {
	if r.alloc.Current() == 1 && !readvSingle {
		b, err := ReadBuffer(r.Reader)
		if b.IsFull() {
			r.alloc.Adjust(1)
		}
		if r.counter != nil && b != nil {
			r.counter.Add(int64(b.Len()))
		}
		return MultiBuffer{b}, err
	}

	if r.alloc.Current() == 1 {
		// One buffer: read it the same way, so that an idle connection does
		// not hold it while waiting. The strategy grows only on a full
		// buffer, as it did when this went through ReadBuffer.
		mb, err := r.readMulti()
		if r.counter != nil && mb != nil {
			r.counter.Add(int64(mb.Len()))
		}
		if err != nil {
			return nil, err
		}
		if len(mb) == 1 && mb[0].IsFull() {
			r.alloc.Adjust(1)
		}
		return mb, nil
	}

	mb, err := r.readMulti()
	if r.counter != nil && mb != nil {
		r.counter.Add(int64(mb.Len()))
	}
	if err != nil {
		return nil, err
	}
	r.alloc.Adjust(uint32(len(mb)))
	return mb, nil
}

var useReadv bool

func init() {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	value := platform.NewEnvFlag(platform.UseReadV).GetValue(func() string { return defaultFlagValue })
	switch value {
	case defaultFlagValue, "auto", "enable":
		useReadv = true
	}
}
