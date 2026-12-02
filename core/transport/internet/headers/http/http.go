package http

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	// CRLF is the line ending in HTTP header
	CRLF = "\r\n"

	// ENDING is the double line ending between HTTP header and body.
	ENDING = CRLF + CRLF

	// max length of HTTP header. Safety precaution for DDoS attack.
	maxHeaderLength = 8192
)

var (
	ErrHeaderToLong = errors.New("Header too long.")

	ErrHeaderMisMatch = errors.New("Header Mismatch.")
)

type Reader interface {
	Read(io.Reader) (*buf.Buffer, error)
}

type Writer interface {
	Write(io.Writer) error
}

type NoOpReader struct{}

func (NoOpReader) Read(io.Reader) (*buf.Buffer, error) {
	return nil, nil
}

type NoOpWriter struct{}

func (NoOpWriter) Write(io.Writer) error {
	return nil
}

type HeaderReader struct {
	req            *http.Request
	expectedHeader *RequestConfig
}

func (h *HeaderReader) ExpectThisRequest(expectedHeader *RequestConfig) *HeaderReader {
	h.expectedHeader = expectedHeader
	return h
}

func (h *HeaderReader) Read(reader io.Reader) (*buf.Buffer, error) {
	buffer := buf.New()
	totalBytes := int32(0)
	endingDetected := false

	var headerBuf bytes.Buffer

	for totalBytes < maxHeaderLength {
		_, err := buffer.ReadFrom(reader)
		if err != nil {
			buffer.Release()
			return nil, err
		}
		if n := bytes.Index(buffer.Bytes(), []byte(ENDING)); n != -1 {
			headerBuf.Write(buffer.BytesRange(0, int32(n+len(ENDING))))
			buffer.Advance(int32(n + len(ENDING)))
			endingDetected = true
			break
		}
		lenEnding := int32(len(ENDING))
		if buffer.Len() >= lenEnding {
			totalBytes += buffer.Len() - lenEnding
			headerBuf.Write(buffer.BytesRange(0, buffer.Len()-lenEnding))
			leftover := buffer.BytesFrom(-lenEnding)
			buffer.Clear()
			copy(buffer.Extend(lenEnding), leftover)

			if _, err := readRequest(bufio.NewReader(bytes.NewReader(headerBuf.Bytes()))); err != io.ErrUnexpectedEOF {
				buffer.Release()
				return nil, err
			}
		}
	}

	if !endingDetected {
		buffer.Release()
		return nil, ErrHeaderToLong
	}

	// Only the bytes after the header are kept, in a buffer of their own
	// size: the 8 KB read buffer goes back to the pool now rather than when
	// they have been read, which may be the life of the connection.
	leftover := detach(buffer)

	if h.expectedHeader == nil {
		return leftover, nil
	}

	// Parse the request
	if req, err := readRequest(bufio.NewReader(bytes.NewReader(headerBuf.Bytes()))); err != nil {
		return nil, err
	} else {
		h.req = req
	}

	// Check req. A path of "*" (or "/*") takes every path, as on WebSocket
	// and HTTPUpgrade, so each client can send a path of its own. The query
	// string is never compared.
	path := h.req.URL.Path
	hasThisURI := false
	for _, u := range h.expectedHeader.Uri {
		if u == path || u == "*" || u == "/*" {
			hasThisURI = true
			break
		}
	}

	if !hasThisURI {
		return nil, ErrHeaderMisMatch
	}

	return leftover, nil
}

// detach releases b and returns its unread bytes in an exact-size,
// unpooled buffer, or nil if there are none.
func detach(b *buf.Buffer) *buf.Buffer {
	defer b.Release()
	if b.IsEmpty() {
		return nil
	}
	return buf.FromBytes(append([]byte(nil), b.Bytes()...))
}

// HeaderWriter writes a header once. It holds the header as an exact-size
// slice, or, for a server response, only what it is made from: the bytes are
// formed when written, with the Date taken when the writer was made, so a
// connection that has not answered yet holds no buffer for its answer.
type HeaderWriter struct {
	header []byte
	resp   *ResponseConfig
	at     time.Time
}

// NewHeaderWriter returns a HeaderWriter of the bytes in header, which it
// releases.
func NewHeaderWriter(header *buf.Buffer) *HeaderWriter {
	defer header.Release()
	return &HeaderWriter{
		header: append([]byte(nil), header.Bytes()...),
	}
}

func (w *HeaderWriter) Write(writer io.Writer) error {
	header := w.header
	if header == nil && w.resp != nil {
		header = responseHeader(w.resp, w.at)
	}
	w.header = nil
	w.resp = nil
	if header == nil {
		return nil
	}
	return buf.WriteAllBytes(writer, header, nil)
}

type Conn struct {
	net.Conn

	readBuffer          *buf.Buffer
	oneTimeReader       Reader
	oneTimeWriter       Writer
	errorWriter         Writer
	errorMismatchWriter Writer
	errorTooLongWriter  Writer
	errReason           error
}

func NewConn(conn net.Conn, reader Reader, writer Writer, errorWriter Writer, errorMismatchWriter Writer, errorTooLongWriter Writer) *Conn {
	return &Conn{
		Conn:                conn,
		oneTimeReader:       reader,
		oneTimeWriter:       writer,
		errorWriter:         errorWriter,
		errorMismatchWriter: errorMismatchWriter,
		errorTooLongWriter:  errorTooLongWriter,
	}
}

func (c *Conn) Read(b []byte) (int, error) {
	if c.oneTimeReader != nil {
		buffer, err := c.oneTimeReader.Read(c.Conn)
		if err != nil {
			c.errReason = err
			return 0, err
		}
		c.readBuffer = buffer
		c.oneTimeReader = nil
	}

	if !c.readBuffer.IsEmpty() {
		nBytes, _ := c.readBuffer.Read(b)
		if c.readBuffer.IsEmpty() {
			c.readBuffer.Release()
			c.readBuffer = nil
		}
		return nBytes, nil
	}

	return c.Conn.Read(b)
}

// WaitReadable implements stat.ReadWaiter: once the request header and any
// bytes read with it have been handed out, a Read is a Read of the inner
// connection, which is then the one to wait on.
func (c *Conn) WaitReadable() error {
	if c.oneTimeReader != nil || !c.readBuffer.IsEmpty() {
		return nil
	}
	return stat.WaitReadable(c.Conn)
}

// Write implements io.Writer.
func (c *Conn) Write(b []byte) (int, error) {
	if c.oneTimeWriter != nil {
		err := c.oneTimeWriter.Write(c.Conn)
		c.oneTimeWriter = nil
		if err != nil {
			return 0, err
		}
	}

	return c.Conn.Write(b)
}

// Close implements net.Conn.Close().
func (c *Conn) Close() error {
	if c.oneTimeWriter != nil && c.errorWriter != nil {
		// Connection is being closed but header wasn't sent. This means the client request
		// is probably not valid. Sending back a server error header in this case.

		// Write response based on error reason
		switch c.errReason {
		case ErrHeaderMisMatch:
			c.errorMismatchWriter.Write(c.Conn)
		case ErrHeaderToLong:
			c.errorTooLongWriter.Write(c.Conn)
		default:
			c.errorWriter.Write(c.Conn)
		}
	}

	return c.Conn.Close()
}

// formResponseHeader returns a HeaderWriter of the response, formed when it
// is written, its Date (if not configured) being now.
func formResponseHeader(config *ResponseConfig) *HeaderWriter {
	return &HeaderWriter{
		resp: config,
		at:   time.Now(),
	}
}

// responseHeader forms the response header bytes, at being its Date.
func responseHeader(config *ResponseConfig, at time.Time) []byte {
	var header strings.Builder
	header.WriteString(strings.Join([]string{config.GetFullVersion(), config.GetStatusValue().Code, config.GetStatusValue().Reason}, " "))
	header.WriteString(CRLF)

	headers := config.PickHeaders()
	for _, h := range headers {
		header.WriteString(h)
		header.WriteString(CRLF)
	}
	if !config.HasHeader("Date") {
		header.WriteString("Date: ")
		header.WriteString(at.Format(http.TimeFormat))
		header.WriteString(CRLF)
	}
	header.WriteString(CRLF)
	return []byte(header.String())
}

type Authenticator struct {
	config *Config
}

func (a Authenticator) GetClientWriter() *HeaderWriter {
	var header strings.Builder
	config := a.config.Request
	header.WriteString(strings.Join([]string{config.GetMethodValue(), config.PickURI(), config.GetFullVersion()}, " "))
	header.WriteString(CRLF)

	headers := config.PickHeaders()
	for _, h := range headers {
		header.WriteString(h)
		header.WriteString(CRLF)
	}
	header.WriteString(CRLF)
	return &HeaderWriter{
		header: []byte(header.String()),
	}
}

// GetServerWriter returns the response header writer. Unlike the one a
// server connection uses, its bytes are formed now.
func (a Authenticator) GetServerWriter() *HeaderWriter {
	return &HeaderWriter{
		header: responseHeader(a.config.Response, time.Now()),
	}
}

func (a Authenticator) Client(conn net.Conn) net.Conn {
	if a.config.Request == nil && a.config.Response == nil {
		return conn
	}
	var reader Reader = NoOpReader{}
	if a.config.Request != nil {
		reader = new(HeaderReader)
	}

	var writer Writer = NoOpWriter{}
	if a.config.Response != nil {
		writer = a.GetClientWriter()
	}
	return NewConn(conn, reader, writer, NoOpWriter{}, NoOpWriter{}, NoOpWriter{})
}

func (a Authenticator) Server(conn net.Conn) net.Conn {
	if a.config.Request == nil && a.config.Response == nil {
		return conn
	}
	return NewConn(conn, new(HeaderReader).ExpectThisRequest(a.config.Request), formResponseHeader(a.config.Response),
		formResponseHeader(resp400),
		formResponseHeader(resp404),
		formResponseHeader(resp400))
}

func NewAuthenticator(ctx context.Context, config *Config) (Authenticator, error) {
	return Authenticator{
		config: config,
	}, nil
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewAuthenticator(ctx, config.(*Config))
	}))
}
