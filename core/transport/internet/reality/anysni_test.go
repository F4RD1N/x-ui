package reality

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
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
	r      *bytes.Reader
	remote string
}

func (m *mockConn) Read(p []byte) (int, error) { return m.r.Read(p) }
func (m *mockConn) Close() error               { return nil }
func (m *mockConn) RemoteAddr() gonet.Addr {
	r := m.remote
	if r == "" {
		r = "198.51.100.7:40000" // a public client
	}
	a, _ := gonet.ResolveTCPAddr("tcp", r)
	return a
}

// fake DNS and local addresses for the tests (no network).
var fakeDNS = map[string][]gonet.IP{
	"www.microsoft.com": {gonet.ParseIP("2600:1406::1"), gonet.ParseIP("23.45.67.89")},
	"self.example":      {gonet.ParseIP("203.0.113.10")}, // this machine, see fakeLocal
	"mixed.example":     {gonet.ParseIP("23.45.67.90"), gonet.ParseIP("203.0.113.10")},
	"lan.example":       {gonet.ParseIP("10.1.2.3")},
	"lo.example":        {gonet.ParseIP("127.0.0.1")},
	"cgnat.example":     {gonet.ParseIP("100.72.1.1")},
	"public.example":    {gonet.ParseIP("23.45.67.91")},
}

var fakeLocal = []gonet.IP{gonet.ParseIP("203.0.113.10"), gonet.ParseIP("127.0.0.1")}

func resetAnySNIState() {
	anySNISeen.Range(func(k, _ any) bool { anySNISeen.Delete(k); return true })
	sniLookups.Range(func(k, _ any) bool { sniLookups.Delete(k); return true })
	anySNICount.Store(0)
	anySNIInFlight.Store(0)
	localIPs.Lock()
	localIPs.expires = time.Time{}
	localIPs.Unlock()
}

func init() { // no network in unit tests
	ensureRecordLensFn = func(*reality.Config, string) {}
	lookupIPFn = func(_ context.Context, h string) ([]gonet.IP, error) {
		if ips, ok := fakeDNS[h]; ok {
			return ips, nil
		}
		return nil, errors.New("no such host")
	}
	localIPsFn = func() []gonet.IP { return fakeLocal }
}

func TestAdmitSNICap(t *testing.T) {
	resetAnySNIState()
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
	resetAnySNIState()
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
	resetAnySNIState()
	hello := captureClientHello(t, "www.microsoft.com")
	cfg := &reality.Config{ServerNames: map[string]bool{"*": true}, Dest: "default.example:443", Type: "tcp"}
	rc, out, followed := anySNI(&mockConn{r: bytes.NewReader(hello)}, cfg)

	if !followed || out.Dest != "23.45.67.89:443" {
		t.Fatalf("Dest = %q followed=%v, want the pinned IPv4 23.45.67.89:443", out.Dest, followed)
	}
	if anySNIInFlight.Load() != 1 {
		t.Fatalf("in-flight = %d, want 1 for a followed SNI", anySNIInFlight.Load())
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
	_, out, followed := anySNI(&mockConn{r: bytes.NewReader(hello)}, cfg)
	if followed || out.Dest != "listed.example:8443" {
		t.Fatalf("Dest = %q, want the configured listed.example:8443 for an explicitly listed SNI", out.Dest)
	}
}

func TestAnySNINonTLSPassthrough(t *testing.T) {
	junk := []byte("not a tls record at all, just bytes")
	cfg := &reality.Config{ServerNames: map[string]bool{"*": true}, Dest: "default.example:443", Type: "tcp"}
	rc, out, followed := anySNI(&mockConn{r: bytes.NewReader(junk)}, cfg)
	if followed || out.Dest != "default.example:443" {
		t.Fatalf("non-TLS input must keep the configured Dest, got %q", out.Dest)
	}
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, junk) {
		t.Fatal("non-TLS bytes must be replayed unchanged")
	}
}

// The 11.24 incident: an SNI resolving to this machine (or to loopback/private
// space) made the server dial its own listener in an endless loop. None of these
// may be followed; they must behave like an unlisted SNI.
func TestAnySNIRefusesUnsafeTargets(t *testing.T) {
	cases := []struct{ sni, remote, why string }{
		{"self.example", "", "resolves to this machine"},
		{"mixed.example", "", "one of its addresses is this machine"},
		{"lan.example", "", "private address"},
		{"lo.example", "", "loopback"},
		{"cgnat.example", "", "CGNAT"},
		{"unresolvable.example", "", "does not resolve"},
		{"public.example", "203.0.113.10:5555", "connection comes from this machine"},
		{"public.example", "127.0.0.1:5555", "connection comes from loopback"},
	}
	for _, c := range cases {
		resetAnySNIState()
		hello := captureClientHello(t, c.sni)
		cfg := &reality.Config{ServerNames: map[string]bool{"*": true}, Dest: "default.example:443", Type: "tcp"}
		rc, out, followed := anySNI(&mockConn{r: bytes.NewReader(hello), remote: c.remote}, cfg)
		if followed || out != cfg || out.ServerNames[c.sni] {
			t.Fatalf("%s (%s): followed=%v Dest=%q, want not followed with the original config", c.sni, c.why, followed, out.Dest)
		}
		if anySNIInFlight.Load() != 0 {
			t.Fatalf("%s: in-flight %d, want 0 when not followed", c.sni, anySNIInFlight.Load())
		}
		if got, _ := io.ReadAll(rc); !bytes.Equal(got, hello) {
			t.Fatalf("%s: handshake bytes not replayed intact", c.sni)
		}
	}
}

func TestAnySNIInFlightCap(t *testing.T) {
	resetAnySNIState()
	anySNIInFlight.Store(maxAnySNIInFlight)
	hello := captureClientHello(t, "public.example")
	cfg := &reality.Config{ServerNames: map[string]bool{"*": true}, Dest: "default.example:443", Type: "tcp"}
	if _, _, followed := anySNI(&mockConn{r: bytes.NewReader(hello)}, cfg); followed {
		t.Fatal("followed past the in-flight cap")
	}
	if anySNIInFlight.Load() != maxAnySNIInFlight {
		t.Fatalf("in-flight = %d, want unchanged %d", anySNIInFlight.Load(), maxAnySNIInFlight)
	}
	resetAnySNIState()
}
