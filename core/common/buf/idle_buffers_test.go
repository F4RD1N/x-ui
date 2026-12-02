//go:build !wasm && !openbsd

package buf_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	. "github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// recordWriter records every Write call it gets.
type recordWriter struct{ calls [][]byte }

func (w *recordWriter) Write(b []byte) (int, error) {
	w.calls = append(w.calls, append([]byte(nil), b...))
	return len(b), nil
}

// recordMBWriter is a buf.Writer that is not an io.Writer.
type recordMBWriter struct{ calls [][]byte }

func (w *recordMBWriter) WriteMultiBuffer(mb MultiBuffer) error {
	b := make([]byte, mb.Len())
	mb.Copy(b)
	ReleaseMulti(mb)
	w.calls = append(w.calls, b)
	return nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func mbOf(b []byte) MultiBuffer {
	return MergeBytes(nil, b)
}

// TestBufferedWriterSmallHeader: a small header held before the first
// payload reaches the underlying writer in the same single call as it did.
func TestBufferedWriterSmallHeader(t *testing.T) {
	for _, mbWriter := range []bool{false, true} {
		header := []byte{0, 0}
		payload := randBytes(3000)
		var calls *[][]byte
		var w *BufferedWriter
		if mbWriter {
			r := &recordMBWriter{}
			calls = &r.calls
			w = NewBufferedWriter(r)
		} else {
			r := &recordWriter{}
			calls = &r.calls
			w = NewBufferedWriter(NewWriter(r))
		}
		if _, err := w.Write(header); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		w.SetFlushNext()
		if len(*calls) != 0 {
			t.Fatal("written before the payload")
		}
		if err := w.WriteMultiBuffer(mbOf(payload)); err != nil {
			t.Fatal(err)
		}
		want := append(append(append([]byte(nil), header...), 7), payload...)
		if len(*calls) != 1 || !bytes.Equal((*calls)[0], want) {
			t.Fatalf("mbWriter=%v: calls %d, first %d bytes", mbWriter, len(*calls), len((*calls)[0]))
		}
		// Unbuffered from now on: each write goes straight through.
		if err := w.WriteMultiBuffer(mbOf([]byte("x"))); err != nil {
			t.Fatal(err)
		}
		if len(*calls) != 2 {
			t.Fatal("not unbuffered after flushNext")
		}
	}
}

// TestBufferedWriterSegmentation: any mix of writes gives the same calls as
// an 8 KB buffer filled from the start.
func TestBufferedWriterSegmentation(t *testing.T) {
	sizes := []int{1, 300, 211, 1, 600, 9000, 5, 20000, 100}
	r := &recordWriter{}
	w := NewBufferedWriter(NewWriter(r))
	var all []byte
	for i, n := range sizes {
		b := randBytes(n)
		all = append(all, b...)
		if i%2 == 0 {
			w.Write(b)
		} else {
			w.WriteMultiBuffer(mbOf(b))
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for i, c := range r.calls {
		got = append(got, c...)
		if i < len(r.calls)-1 && len(c) != Size {
			t.Fatalf("call %d is %d bytes, not a full buffer", i, len(c))
		}
	}
	if !bytes.Equal(got, all) {
		t.Fatal("bytes differ")
	}
	// Flush with nothing written, Close, SetBuffered(false) with a small one.
	r2 := &recordWriter{}
	w2 := NewBufferedWriter(NewWriter(r2))
	must(t, w2.Flush())
	w2.Write([]byte("ab"))
	must(t, w2.SetBuffered(false))
	w2.Write([]byte("cd"))
	if len(r2.calls) != 2 || string(r2.calls[0]) != "ab" || string(r2.calls[1]) != "cd" {
		t.Fatalf("calls %q", r2.calls)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	must(t, err)
	s, err := l.Accept()
	must(t, err)
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

// readAll reads from r until n bytes or an error.
func readAll(r Reader, n int) ([]byte, error) {
	var got []byte
	for len(got) < n {
		mb, err := r.ReadMultiBuffer()
		for _, b := range mb {
			if b != nil { // SingleReader gives {nil} with an error
				got = append(got, b.Bytes()...)
			}
		}
		ReleaseMulti(mb)
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// TestIdleReaders: readv and single readers, idle between writes, through a
// counter connection, read every byte in order, see EOF, and give back a
// deadline or a close while parked.
func TestIdleReaders(t *testing.T) {
	kinds := map[string]func(net.Conn) Reader{
		"readv": func(c net.Conn) Reader { return NewReader(c) },
		"single": func(c net.Conn) Reader {
			return NewReader(&stat.CounterConnection{Connection: c})
		},
	}
	for name, mk := range kinds {
		t.Run(name, func(t *testing.T) {
			client, server := tcpPair(t)
			defer server.Close()
			r := mk(server)
			if _, ok := r.(*ReadVReader); ok != (name == "readv") {
				t.Fatalf("got %T", r)
			}
			chunks := []int{5, 100000, 1, 8192, 300000, 7}
			for _, n := range chunks {
				b := randBytes(n)
				go client.Write(b)
				got, err := readAll(r, n)
				must(t, err)
				if !bytes.Equal(got, b) {
					t.Fatalf("chunk of %d: got %d bytes, differ", n, len(got))
				}
				time.Sleep(10 * time.Millisecond)
			}

			// A deadline while parked is returned.
			server.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, err := r.ReadMultiBuffer()
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("deadline: %v", err)
			}
			server.SetReadDeadline(time.Time{})

			// Data then EOF.
			client.Write([]byte("tail"))
			client.CloseWrite()
			got, err := readAll(r, 1<<20)
			if err != io.EOF || string(got) != "tail" {
				t.Fatalf("eof: %q %v", got, err)
			}
			client.Close()

			// A close while parked is returned.
			c2, s2 := tcpPair(t)
			defer c2.Close()
			r2 := mk(s2)
			go func() { time.Sleep(50 * time.Millisecond); s2.Close() }()
			if _, err := r2.ReadMultiBuffer(); err == nil {
				t.Fatal("no error after close")
			}
		})
	}
}

// TestReadVStrategyShrinks: after a big burst the readv reader grows, and a
// small read brings it back to one buffer.
func TestReadVStrategyShrinks(t *testing.T) {
	client, server := tcpPair(t)
	defer client.Close()
	defer server.Close()
	rc, err := server.SyscallConn()
	must(t, err)
	r := NewReadVReader(server, rc, nil)
	big := randBytes(1 << 20)
	go client.Write(big)
	got, err := readAll(r, len(big))
	must(t, err)
	if !bytes.Equal(got, big) {
		t.Fatal("big differs")
	}
	client.Write([]byte("s"))
	mb, err := r.ReadMultiBuffer()
	must(t, err)
	if mb.Len() != 1 {
		t.Fatal(mb.Len())
	}
	ReleaseMulti(mb)
	client.Write([]byte("t"))
	mb, err = r.ReadMultiBuffer()
	must(t, err)
	if len(mb) != 1 || mb.String() != "t" {
		t.Fatal(mb.String())
	}
	ReleaseMulti(mb)
}
