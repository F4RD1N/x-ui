package buf_test

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// resetPair returns a server-side conn and a client conn over loopback.
func resetPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return s.(*net.TCPConn), c.(*net.TCPConn)
}

// A peer that resets the connection while the reader sits idle must end the
// read at once (error or EOF), not leave it parked until the idle timeout.
func testResetEndsRead(t *testing.T, wrap func(*net.TCPConn) buf.Reader, burst int) {
	s, c := resetPair(t)
	defer s.Close()
	r := wrap(s)

	payload := make([]byte, burst)
	go c.Write(payload)
	got := 0
	for got < burst {
		mb, err := r.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		got += int(mb.Len())
		buf.ReleaseMulti(mb)
	}

	done := make(chan error, 1)
	go func() {
		for {
			mb, err := r.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				done <- err
				return
			}
		}
	}()
	time.Sleep(100 * time.Millisecond) // reader parks idle
	c.SetLinger(0)
	c.Close()

	select {
	case err := <-done:
		t.Log("read ended with:", err)
	case <-time.After(3 * time.Second):
		s.Close()
		<-done
		t.Fatal("read still parked 3 s after the peer reset the connection")
	}
}

func TestReviewReadVResetWhileIdle(t *testing.T) {
	for _, burst := range []int{2, 300 * 1024} {
		testResetEndsRead(t, func(s *net.TCPConn) buf.Reader { return buf.NewReader(s) }, burst)
	}
}

func TestReviewSingleReaderResetWhileIdle(t *testing.T) {
	testResetEndsRead(t, func(s *net.TCPConn) buf.Reader {
		return &buf.SingleReader{Reader: &stat.CounterConnection{Connection: s}}
	}, 2)
}

// A deadline hit while SingleReader waits for data is reported as the Read
// of the connection reports it.
func TestReviewSingleReaderDeadlineError(t *testing.T) {
	s, c := resetPair(t)
	defer s.Close()
	defer c.Close()
	r := &buf.SingleReader{Reader: &stat.CounterConnection{Connection: s}}
	s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := r.ReadMultiBuffer()
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "read" || !opErr.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %T %v, want a read *net.OpError timeout", err, err)
	}
}
