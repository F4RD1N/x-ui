package inbound

// Retained heap per idle connection through the real VLESS inbound on a TCP +
// HTTP-header transport, with the mux server behind it: run with
//
//	XRAY_IDLE_MEM=2000 go test -run TestIdleConnMemory -v ./proxy/vless/inbound/
//
// Each connection is a loopback TCP conn wrapped as the TCP hub and inbound
// worker wrap it (headers/http server conn, stat.CounterConnection), handled
// by Handler.Process, whose mux connection goes to a mux.ServerWorker. In the
// "answered" case the client opens one mux stream to a loopback echo server
// through a freedom-like outbound (buf.NewReader on the dialed conn), gets
// its echo back and then goes idle; in the "silent" case it sends the request
// header and nothing else, so the server has not answered yet.

import (
	"bytes"
	"context"
	"net"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/headers/http"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type memCounter struct{ v atomic.Int64 }

func (c *memCounter) Value() int64      { return c.v.Load() }
func (c *memCounter) Set(v int64) int64 { return c.v.Swap(v) }
func (c *memCounter) Add(v int64) int64 { return c.v.Add(v) }

// echoDispatcher is the routing behind the inbound: mux.cool goes to a mux
// server worker, every stream to a freedom-like outbound dialing echoAddr.
type echoDispatcher struct {
	echoAddr string
}

func (*echoDispatcher) Type() interface{} { return nil }
func (*echoDispatcher) Start() error      { return nil }
func (*echoDispatcher) Close() error      { return nil }

func (d *echoDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*transport.Link, error) {
	upR, upW := pipe.New(pipe.WithSizeLimit(512 * 1024))
	downR, downW := pipe.New(pipe.WithSizeLimit(512 * 1024))
	go func() {
		conn, err := net.Dial("tcp", d.echoAddr)
		if err != nil {
			return
		}
		go buf.Copy(upR, buf.NewWriter(conn))
		buf.Copy(buf.NewReader(conn), downW)
	}()
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

func (d *echoDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error {
	if _, err := mux.NewServerWorker(ctx, d, link); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func echoServer(t *testing.T) net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				var b [64]byte
				for {
					n, err := c.Read(b[:])
					if err != nil {
						return
					}
					c.Write(b[:n])
				}
			}()
		}
	}()
	return l
}

func heapNow() runtime.MemStats {
	var m runtime.MemStats
	for i := 0; i < 4; i++ { // sync.Pool contents go after two
		runtime.GC()
	}
	runtime.ReadMemStats(&m)
	return m
}

func TestIdleConnMemory(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("XRAY_IDLE_MEM"))
	if n <= 0 {
		t.Skip("set XRAY_IDLE_MEM=<connections> to run")
	}
	for _, answered := range []bool{true, false} {
		name := "silent"
		if answered {
			name = "answered"
		}
		t.Run(name, func(t *testing.T) { idleConnMemory(t, n, answered) })
	}
}

func idleConnMemory(t *testing.T, n int, answered bool) {
	id := uuid.New()
	user := &protocol.MemoryUser{Email: "u", Account: &vless.MemoryAccount{ID: protocol.NewID(id)}}
	validator := new(vless.MemoryValidator)
	if err := validator.Add(user); err != nil {
		t.Fatal(err)
	}
	h := &Handler{policyManager: policy.DefaultManager{}, validator: validator}

	echo := echoServer(t)
	defer echo.Close()
	d := &echoDispatcher{echoAddr: echo.Addr().String()}

	auth, err := http.NewAuthenticator(context.Background(), &http.Config{
		Request: &http.RequestConfig{Uri: []string{"/"}, Header: []*http.Header{
			{Name: "Host", Value: []string{"www.example.com"}},
			{Name: "User-Agent", Value: []string{"Mozilla/5.0"}},
		}},
		Response: &http.ResponseConfig{
			Version: &http.Version{Value: "1.1"},
			Status:  &http.Status{Code: "200", Reason: "OK"},
			Header:  []*http.Header{{Name: "Content-Type", Value: []string{"application/octet-stream"}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up, down := new(memCounter), new(memCounter)
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				conn := &stat.CounterConnection{Connection: auth.Server(raw), ReadCounter: up, WriteCounter: down}
				cctx := session.ContextWithInbound(ctx, &session.Inbound{Source: xnet.DestinationFromAddr(raw.RemoteAddr()), Conn: conn})
				h.Process(cctx, xnet.Network_TCP, conn, d)
				conn.Close()
			}()
		}
	}()

	// The client's first packet: HTTP request header, VLESS request header
	// (mux), and when answered a mux frame opening a stream with "ping".
	var first bytes.Buffer
	first.WriteString("GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
	if err := encoding.EncodeRequestHeader(&first, &protocol.RequestHeader{
		Version: encoding.Version, User: user, Command: protocol.RequestCommandMux,
	}, &encoding.Addons{}); err != nil {
		t.Fatal(err)
	}
	if answered {
		frame := buf.New()
		meta := mux.FrameMetadata{SessionID: 1, SessionStatus: mux.SessionStatusNew, Option: mux.OptionData,
			Target: xnet.TCPDestination(xnet.DomainAddress("echo.example.com"), 7)}
		if err := meta.WriteTo(frame); err != nil {
			t.Fatal(err)
		}
		frame.Write([]byte{0, 4})
		frame.WriteString("ping")
		first.Write(frame.Bytes())
		frame.Release()
	}

	time.Sleep(200 * time.Millisecond)
	before := heapNow()
	g0 := runtime.NumGoroutine()

	conns := make([]net.Conn, 0, n)
	reply := make([]byte, 512)
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		if _, err := c.Write(first.Bytes()); err != nil {
			t.Fatal(err)
		}
		if answered {
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			got := 0
			for !bytes.Contains(reply[:got], []byte("ping")) {
				m, err := c.Read(reply[got:])
				if err != nil {
					t.Fatalf("conn %d: %v after %q", i, err, reply[:got])
				}
				got += m
			}
			if !bytes.HasPrefix(reply, []byte("HTTP/1.1 200 OK\r\n")) {
				t.Fatalf("reply %q", reply[:got])
			}
		}
	}
	time.Sleep(time.Second) // everything parked
	after := heapNow()
	g1 := runtime.NumGoroutine()

	per := func(a, b uint64) float64 { return (float64(a) - float64(b)) / float64(n) / 1024 }
	t.Logf("%d idle conns (%s): heap alloc %.1f KiB/conn, heap inuse %.1f KiB/conn, stacks %.1f KiB/conn, %.1f goroutines/conn",
		n, map[bool]string{true: "answered", false: "silent"}[answered],
		per(after.HeapAlloc, before.HeapAlloc), per(after.HeapInuse, before.HeapInuse),
		per(after.StackInuse, before.StackInuse), float64(g1-g0)/float64(n))

	if p := os.Getenv("XRAY_IDLE_MEM_PROFILE"); p != "" {
		f, err := os.Create(p + "." + map[bool]string{true: "answered", false: "silent"}[answered])
		if err == nil {
			runtime.GC()
			pprof.Lookup("heap").WriteTo(f, 0)
			f.Close()
		}
	}

	cancel()
	for _, c := range conns {
		c.Close()
	}
}
