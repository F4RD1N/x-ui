package http

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

var testResponse = &ResponseConfig{
	Version: &Version{Value: "1.1"},
	Status:  &Status{Code: "200", Reason: "OK"},
	Header: []*Header{
		{Name: "Content-Type", Value: []string{"application/octet-stream"}},
		{Name: "Connection", Value: []string{"keep-alive"}},
	},
}

// oldResponse is the response the 8 KB buffer version formed, Date at.
func oldResponse(config *ResponseConfig, at time.Time) string {
	s := strings.Join([]string{config.GetFullVersion(), config.GetStatusValue().Code, config.GetStatusValue().Reason}, " ") + CRLF
	for _, h := range config.PickHeaders() {
		s += h + CRLF
	}
	if !config.HasHeader("Date") {
		s += "Date: " + at.Format(http.TimeFormat) + CRLF
	}
	return s + CRLF
}

func TestResponseHeaderBytes(t *testing.T) {
	withDate := &ResponseConfig{Header: []*Header{{Name: "Date", Value: []string{"x"}}}}
	for _, config := range []*ResponseConfig{testResponse, resp400, resp404, withDate} {
		w := formResponseHeader(config)
		if w.header != nil {
			t.Fatal("formed before written")
		}
		var out bytes.Buffer
		if err := w.Write(&out); err != nil {
			t.Fatal(err)
		}
		if want := oldResponse(config, w.at); out.String() != want {
			t.Fatalf("got %q want %q", out.String(), want)
		}
		// Written once only.
		if err := w.Write(&out); err != nil || out.Len() != len(oldResponse(config, w.at)) {
			t.Fatal("written twice")
		}
	}
}

// chunkReader returns s in reads of the given sizes, then the rest.
type chunkReader struct {
	s      string
	chunks []int
}

func (r *chunkReader) Read(b []byte) (int, error) {
	if r.s == "" {
		return 0, io.EOF
	}
	n := len(r.s)
	if len(r.chunks) > 0 {
		n = min(n, r.chunks[0])
		r.chunks = r.chunks[1:]
	}
	n = copy(b, r.s[:n])
	r.s = r.s[n:]
	return n, nil
}

func request(path string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Test-Agent\r\n\r\n"
}

func TestHeaderReaderLeftover(t *testing.T) {
	expected := &RequestConfig{Uri: []string{"/p"}}
	body := strings.Repeat("0123456789", 900) // more than a buffer
	cases := []struct {
		name string
		r    func(string) io.Reader
	}{
		{"whole", func(s string) io.Reader { return strings.NewReader(s) }},
		// The request line and a bit more (a header cut inside its request
		// line or at a CR is refused, as it always was), the rest of it with
		// two body bytes, then the body a few bytes at a time.
		{"pieces", func(s string) io.Reader {
			i := strings.Index(s, CRLF) + 2
			return &chunkReader{s: s, chunks: []int{i + 9, len(request("/p")) - i - 7, 3, 1, 1, 30}}
		}},
		{"halves", func(s string) io.Reader { return iotest.HalfReader(strings.NewReader(s)) }},
	}
	for _, c := range cases {
		for _, tail := range []string{"", "x", "vless-payload", body} {
			r := c.r(request("/p") + tail)
			b, err := new(HeaderReader).ExpectThisRequest(expected).Read(r)
			if err != nil {
				t.Fatal(c.name, err)
			}
			rest, _ := io.ReadAll(r)
			got := string(rest)
			if b != nil {
				got = b.String() + got
			}
			if got != tail {
				t.Fatalf("%s: leftover %d bytes, want %d", c.name, len(got), len(tail))
			}
			if b != nil && b.Cap() != b.Len() {
				t.Fatalf("%s: leftover kept in a %d-byte buffer for %d bytes", c.name, b.Cap(), b.Len())
			}
			if tail == "" && b != nil {
				t.Fatal("empty leftover not nil")
			}
		}
	}
	// Mismatch and too long are still reported.
	if _, err := new(HeaderReader).ExpectThisRequest(expected).Read(strings.NewReader(request("/q") + "x")); err != ErrHeaderMisMatch {
		t.Fatal(err)
	}
	// A header longer than one buffer is still taken, leftover and all.
	large := "POST /p HTTP/1.1\r\nX: " + strings.Repeat("a", 9000) + "\r\n\r\n"
	b, err := new(HeaderReader).ExpectThisRequest(expected).Read(strings.NewReader(large + "zz"))
	if err != nil || b.String() != "zz" || b.Cap() != 2 {
		t.Fatal("large header", err)
	}
	long := "POST /p HTTP/1.1\r\nX: " + strings.Repeat("a", 20000) + "\r\n\r\n"
	if _, err := new(HeaderReader).ExpectThisRequest(expected).Read(strings.NewReader(long)); err != ErrHeaderToLong {
		t.Fatal(err)
	}
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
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
	return c.(*net.TCPConn), s.(*net.TCPConn)
}

func readN(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestServerConn(t *testing.T) {
	auth := Authenticator{config: &Config{Request: &RequestConfig{Uri: []string{"/p"}}, Response: testResponse}}
	client, server := tcpPair(t)
	defer client.Close()
	conn := auth.Server(server).(*Conn)
	defer conn.Close()
	at := conn.oneTimeWriter.(*HeaderWriter).at

	// Header in pieces, then the first payload with it.
	req := request("/p")
	go func() {
		i := strings.Index(req, CRLF) + 2
		client.Write([]byte(req[:i+9]))
		time.Sleep(10 * time.Millisecond)
		client.Write([]byte(req[i+9:] + "hello"))
	}()
	if got := readN(t, conn, 5); got != "hello" {
		t.Fatal(got)
	}
	if conn.readBuffer != nil {
		t.Fatal("leftover kept after it was read")
	}

	// Waits on the socket now, then reads what came.
	sc := &stat.CounterConnection{Connection: conn}
	done := make(chan error, 1)
	go func() { done <- stat.WaitReadable(sc) }()
	select {
	case <-done:
		t.Fatal("did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	client.Write([]byte("more"))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := readN(t, conn, 4); got != "more" {
		t.Fatal(got)
	}

	// The response header goes with the first write, Date of the accept.
	conn.Write([]byte("world"))
	want := oldResponse(testResponse, at) + "world"
	if got := readN(t, client, len(want)); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestServerConnMismatch(t *testing.T) {
	auth := Authenticator{config: &Config{Request: &RequestConfig{Uri: []string{"/p"}}, Response: testResponse}}
	client, server := tcpPair(t)
	defer client.Close()
	conn := auth.Server(server).(*Conn)
	at := conn.errorMismatchWriter.(*HeaderWriter).at
	client.Write([]byte(request("/other")))
	if _, err := conn.Read(make([]byte, 10)); err != ErrHeaderMisMatch {
		t.Fatal(err)
	}
	conn.Close()
	got, _ := io.ReadAll(client)
	if want := oldResponse(resp404, at); string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
