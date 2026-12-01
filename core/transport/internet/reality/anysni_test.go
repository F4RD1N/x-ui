package reality

import (
	"bytes"
	"crypto/tls"
	"io"
	gonet "net"
	"testing"
	"time"

	reality "github.com/xtls/reality"
)

// captureClientHello drives a real TLS client over an in-memory pipe and returns
// the first record it writes (the ClientHello), so the test uses a genuine hello.
func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	a, b := gonet.Pipe()
	out := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := b.Read(buf)
		out <- append([]byte(nil), buf[:n]...)
		b.Close()
	}()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13}).Handshake(); a.Close() }()
	select {
	case rec := <-out:
		return rec
	case <-time.After(3 * time.Second):
		t.Fatal("timed out capturing ClientHello")
		return nil
	}
}

// mockConn serves a fixed byte stream (the captured hello) then EOF.
type mockConn struct {
	gonet.Conn
	r *bytes.Reader
}

func (m *mockConn) Read(p []byte) (int, error) { return m.r.Read(p) }
func (m *mockConn) Close() error               { return nil }

func init() { ensureRecordLensFn = func(*reality.Config, string) {} } // no network in unit tests

func TestAdmitSNICap(t *testing.T) {
	anySNISeen.Range(func(k, _ any) bool { anySNISeen.Delete(k); return true })
	anySNICount.Store(maxAnySNI - 1)
	if !admitSNI("a.example") {
		t.Fatal("first new SNI under the cap must be admitted")
	}
	if admitSNI("b.example") {
		t.Fatal("a new SNI past the cap must be refused")
	}
	if !admitSNI("a.example") {
		t.Fatal("an already-admitted SNI must stay admitted after the cap")
	}
	anySNISeen.Range(func(k, _ any) bool { anySNISeen.Delete(k); return true })
	anySNICount.Store(0)
}

func TestPeekSNI(t *testing.T) {
	hello := captureClientHello(t, "example.org")
	cached, sni := peekSNI(&mockConn{r: bytes.NewReader(hello)})
	if sni != "example.org" {
		t.Fatalf("sni = %q, want example.org", sni)
	}
	if !bytes.Equal(cached, hello) {
		t.Fatalf("cached %d bytes, want the full %d-byte record replayed", len(cached), len(hello))
	}
}

func TestAnySNIDestFollowsSNI(t *testing.T) {
	hello := captureClientHello(t, "www.microsoft.com")
	cfg := &reality.Config{ServerNames: map[string]bool{"*": true}, Dest: "default.example:443", Type: "tcp"}
	rc, out := anySNI(&mockConn{r: bytes.NewReader(hello)}, cfg)

	if out.Dest != "www.microsoft.com:443" {
		t.Fatalf("Dest = %q, want www.microsoft.com:443 (dest should follow the SNI)", out.Dest)
	}
	if !out.ServerNames["www.microsoft.com"] {
		t.Fatal("SNI not added to ServerNames, REALITY would not engage")
	}
	if cfg.ServerNames["www.microsoft.com"] || cfg.Dest != "default.example:443" {
		t.Fatal("original shared config was mutated; per-connection clone required")
	}
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, hello) {
		t.Fatalf("replay = %d bytes, want the original %d (handshake bytes must be intact)", len(got), len(hello))
	}
}

func TestAnySNIExplicitKeepsDest(t *testing.T) {
	hello := captureClientHello(t, "listed.example")
	cfg := &reality.Config{ServerNames: map[string]bool{"*": true, "listed.example": true}, Dest: "listed.example:8443", Type: "tcp"}
	_, out := anySNI(&mockConn{r: bytes.NewReader(hello)}, cfg)
	if out.Dest != "listed.example:8443" {
		t.Fatalf("Dest = %q, want the configured listed.example:8443 for an explicitly listed SNI", out.Dest)
	}
}

func TestAnySNINonTLSPassthrough(t *testing.T) {
	junk := []byte("not a tls record at all, just bytes")
	cfg := &reality.Config{ServerNames: map[string]bool{"*": true}, Dest: "default.example:443", Type: "tcp"}
	rc, out := anySNI(&mockConn{r: bytes.NewReader(junk)}, cfg)
	if out.Dest != "default.example:443" {
		t.Fatalf("non-TLS input must keep the configured Dest, got %q", out.Dest)
	}
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, junk) {
		t.Fatal("non-TLS bytes must be replayed unchanged")
	}
}
