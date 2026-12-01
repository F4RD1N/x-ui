package reality

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	utls "github.com/refraction-networking/utls"
	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	tlssniff "github.com/xtls/xray-core/common/protocol/tls"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/net/http2"
)

type Conn struct {
	*reality.Conn
}

func (c *Conn) HandshakeAddress() net.Address {
	if err := c.Handshake(); err != nil {
		return nil
	}
	state := c.ConnectionState()
	if state.ServerName == "" {
		return nil
	}
	return net.ParseAddress(state.ServerName)
}

func Server(c net.Conn, config *reality.Config) (net.Conn, error) {
	// Any-SNI: when serverNames contains "*", accept whatever SNI the client
	// sends and borrow the certificate from that site (Dest follows SNI), so a
	// client may set any SNI. Explicitly listed names keep the configured Dest.
	if config != nil && config.ServerNames["*"] {
		var followed bool
		c, config, followed = anySNI(c, config)
		if followed {
			// reality.Server blocks for as long as it relays a client that is
			// not authenticated, so this counts live followed relays.
			defer anySNIInFlight.Add(-1)
		}
	}
	realityConn, err := reality.Server(context.Background(), c, config)
	return &Conn{Conn: realityConn}, err
}

// anySNI peeks the client's ClientHello, and for an SNI that is not explicitly
// listed, returns a per-connection config whose Dest is that site (so its real
// certificate is borrowed). The peeked bytes are replayed to the handshake.
// followed reports whether the SNI was followed; the caller then owns one
// anySNIInFlight slot and must release it.
//
// Following an SNI makes this server open a connection to the host the client
// names. 2.9.0-dialect.11.24 followed any name, and an SNI resolving to the
// server itself (or to another server with "*") made each connection dial this
// listener again: an endless self-loop that exhausted 4M file descriptors on the
// production fleet within half an hour. So the target must resolve only to
// public addresses that are not this machine's, the resolved IP is pinned as
// Dest, connections from this machine are never followed, and live followed
// relays are capped.
func anySNI(c net.Conn, config *reality.Config) (net.Conn, *reality.Config, bool) {
	cached, sni := peekSNI(c)
	if len(cached) == 0 {
		return c, config, false
	}
	rc := &cachedConn{Conn: c, cached: cached}
	if sni == "" || config.ServerNames[sni] {
		return rc, config, false
	}
	if !admitSNI(sni) {
		return rc, config, false // cap reached: behave like an unlisted SNI (REALITY rejects it)
	}
	if isLocalAddr(c.RemoteAddr()) {
		return rc, config, false // a connection from this machine: never follow (loop guard)
	}
	dest, ok := followTarget(sni)
	if !ok {
		return rc, config, false
	}
	if anySNIInFlight.Add(1) > maxAnySNIInFlight {
		anySNIInFlight.Add(-1)
		return rc, config, false
	}
	clone := config.Clone()
	clone.ServerNames = make(map[string]bool, len(config.ServerNames)+1)
	for k, v := range config.ServerNames {
		clone.ServerNames[k] = v
	}
	clone.ServerNames[sni] = true
	clone.Dest = dest
	ensureRecordLensFn(clone, sni)
	return rc, clone, true
}

// maxAnySNIInFlight bounds live followed connections (handshakes plus relays of
// clients that fail authentication). Past it an SNI is treated as unlisted.
const maxAnySNIInFlight = 4096

var anySNIInFlight atomic.Int64

// followTarget resolves sni and returns the pinned "ip:443" to borrow from, or
// false when any address it resolves to is loopback, private, link-local,
// CGNAT, multicast, unspecified or one of this machine's own addresses.
func followTarget(sni string) (string, bool) {
	ips := resolveSNI(sni)
	if len(ips) == 0 {
		return "", false
	}
	var pick gonet.IP
	for _, ip := range ips {
		if !publicIP(ip) || isLocalIP(ip) {
			return "", false
		}
		if pick == nil || (pick.To4() == nil && ip.To4() != nil) {
			pick = ip
		}
	}
	return gonet.JoinHostPort(pick.String(), "443"), true
}

var cgnat = &gonet.IPNet{IP: gonet.IPv4(100, 64, 0, 0), Mask: gonet.CIDRMask(10, 32)}

func publicIP(ip gonet.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		cgnat.Contains(ip))
}

// lookupIPFn and localIPsFn are swapped out by unit tests.
var lookupIPFn = func(ctx context.Context, host string) ([]gonet.IP, error) {
	return gonet.DefaultResolver.LookupIP(ctx, "ip", host)
}

var localIPsFn = func() []gonet.IP {
	addrs, _ := gonet.InterfaceAddrs()
	ips := make([]gonet.IP, 0, len(addrs))
	for _, a := range addrs {
		if n, ok := a.(*gonet.IPNet); ok {
			ips = append(ips, n.IP)
		}
	}
	return ips
}

type sniLookup struct {
	ips     []gonet.IP
	expires time.Time
}

var sniLookups sync.Map // sni -> sniLookup; bounded by admitSNI

func resolveSNI(sni string) []gonet.IP {
	if v, ok := sniLookups.Load(sni); ok && time.Now().Before(v.(sniLookup).expires) {
		return v.(sniLookup).ips
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	ips, err := lookupIPFn(ctx, sni)
	cancel()
	ttl := 5 * time.Minute
	if err != nil || len(ips) == 0 {
		ips, ttl = nil, 30*time.Second
	}
	sniLookups.Store(sni, sniLookup{ips: ips, expires: time.Now().Add(ttl)})
	return ips
}

var localIPs struct {
	sync.Mutex
	ips     []gonet.IP
	expires time.Time
}

func isLocalIP(ip gonet.IP) bool {
	localIPs.Lock()
	if time.Now().After(localIPs.expires) {
		localIPs.ips, localIPs.expires = localIPsFn(), time.Now().Add(30*time.Second)
	}
	list := localIPs.ips
	localIPs.Unlock()
	for _, l := range list {
		if l.Equal(ip) {
			return true
		}
	}
	return false
}

func isLocalAddr(a gonet.Addr) bool {
	if a == nil {
		return false
	}
	host, _, err := gonet.SplitHostPort(a.String())
	if err != nil {
		return false
	}
	ip := gonet.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || isLocalIP(ip))
}

// maxAnySNI bounds how many distinct SNIs one process will follow. Each new SNI
// costs a detection run and cache entries, and anySNI runs before
// authentication, so a prober must not be able to grow this without limit.
const maxAnySNI = 4096

var anySNISeen sync.Map
var anySNICount atomic.Int64

func admitSNI(sni string) bool {
	if _, ok := anySNISeen.Load(sni); ok {
		return true
	}
	if anySNICount.Load() >= maxAnySNI {
		return false
	}
	if _, loaded := anySNISeen.LoadOrStore(sni, struct{}{}); !loaded {
		anySNICount.Add(1)
	}
	return true
}

// ensureRecordLens makes sure REALITY's post-handshake record lengths are known
// for (Dest, SNI). reality.Server waits — sleeping in 5 s steps, indefinitely —
// for GlobalPostHandshakeRecordsLens[Dest+" "+SNI+" "+alpn] after the client is
// authenticated. The listener only detects the configured Dest/serverNames at
// startup, so a followed SNI must be detected here. The first connection for an
// SNI waits for detection (upstream reads the real site's post-handshake
// records with a 5 s deadline, so ~5 s, capped at 6 s); later ones find it
// cached. Waiting less only drops the client into REALITY's own 5 s sleep.
// ensureRecordLensFn is swapped out by unit tests so they stay offline.
var ensureRecordLensFn = ensureRecordLens

func ensureRecordLens(cfg *reality.Config, sni string) {
	d := cfg.Clone()
	d.ServerNames = map[string]bool{sni: true}
	reality.DetectPostHandshakeRecordsLens(d) // no-op for keys already present
	deadline := time.Now().Add(6 * time.Second)
	for {
		done := true
		for alpn := 0; alpn < 3; alpn++ {
			v, _ := reality.GlobalPostHandshakeRecordsLens.Load(cfg.Dest + " " + sni + " " + strconv.Itoa(alpn))
			if _, ok := v.([]int); !ok {
				done = false
				break
			}
		}
		if done || time.Now().After(deadline) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// peekSNI reads exactly the first TLS record and returns it (for replay) plus
// the SNI it carries, or "" when the record is not a parseable ClientHello.
func peekSNI(c net.Conn) ([]byte, string) {
	hdr := make([]byte, 5)
	n, err := io.ReadFull(c, hdr)
	cached := hdr[:n]
	if err != nil || n < 5 || hdr[0] != 22 /* handshake */ {
		return cached, ""
	}
	bodyLen := int(hdr[3])<<8 | int(hdr[4])
	if bodyLen <= 0 || bodyLen > 16384 {
		return cached, ""
	}
	body := make([]byte, bodyLen)
	m, err := io.ReadFull(c, body)
	cached = append(cached, body[:m]...)
	if err != nil {
		return cached, ""
	}
	h, err := tlssniff.SniffTLS(cached)
	if err != nil {
		return cached, ""
	}
	return cached, h.Domain()
}

// cachedConn replays already-read bytes before reading from the connection.
// It must satisfy reality.CloseWriteConn (reality.Server hard-asserts the conn
// to it); this compile-time check fails the build if that ever breaks.
var _ reality.CloseWriteConn = (*cachedConn)(nil)

type cachedConn struct {
	net.Conn
	cached []byte
}

func (c *cachedConn) Read(b []byte) (int, error) {
	if len(c.cached) > 0 {
		n := copy(b, c.cached)
		c.cached = c.cached[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// CloseWrite forwards to the underlying connection. reality.Server requires the
// connection to be a CloseWriteConn (net.Conn + CloseWrite) — it half-closes the
// stream when splicing to the borrowed site — and a *net.TCPConn provides it, but
// embedding the net.Conn interface does not promote it, so forward it explicitly.
func (c *cachedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type UConn struct {
	*utls.UConn
	Config     *Config
	ServerName string
	AuthKey    []byte
	Verified   bool
}

func (c *UConn) HandshakeAddress() net.Address {
	if err := c.Handshake(); err != nil {
		return nil
	}
	state := c.ConnectionState()
	if state.ServerName == "" {
		return nil
	}
	return net.ParseAddress(state.ServerName)
}

func (c *UConn) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if c.Config.Show {
		localAddr := c.LocalAddr().String()
		fmt.Printf("REALITY localAddr: %v\tis using X25519MLKEM768 for TLS' communication: %v\n", localAddr, c.HandshakeState.ServerHello.ServerShare.Group == utls.X25519MLKEM768)
		fmt.Printf("REALITY localAddr: %v\tis using ML-DSA-65 for cert's extra verification: %v\n", localAddr, len(c.Config.Mldsa65Verify) > 0)
	}
	p, _ := reflect.TypeOf(c.Conn).Elem().FieldByName("peerCertificates")
	certs := *(*([]*x509.Certificate))(unsafe.Pointer(uintptr(unsafe.Pointer(c.Conn)) + p.Offset))
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.AuthKey)
		h.Write(pub)
		if bytes.Equal(h.Sum(nil), certs[0].Signature) {
			if len(c.Config.Mldsa65Verify) > 0 {
				if len(certs[0].Extensions) > 0 {
					h.Write(c.HandshakeState.Hello.Raw)
					h.Write(c.HandshakeState.ServerHello.Raw)
					verify, _ := mldsa65.Scheme().UnmarshalBinaryPublicKey(c.Config.Mldsa65Verify)
					if mldsa65.Verify(verify.(*mldsa65.PublicKey), h.Sum(nil), nil, certs[0].Extensions[0].Value) {
						c.Verified = true
						return nil
					}
				}
			} else {
				c.Verified = true
				return nil
			}
		}
	}
	opts := x509.VerifyOptions{
		DNSName:       c.ServerName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

func UClient(c net.Conn, config *Config, ctx context.Context, dest net.Destination) (net.Conn, error) {
	localAddr := c.LocalAddr().String()
	uConn := &UConn{
		Config: config,
	}
	utlsConfig := &utls.Config{
		VerifyPeerCertificate:  uConn.VerifyPeerCertificate,
		ServerName:             config.ServerName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		KeyLogWriter:           KeyLogWriterFromConfig(config),
	}
	if utlsConfig.ServerName == "" {
		utlsConfig.ServerName = dest.Address.String()
	}
	uConn.ServerName = utlsConfig.ServerName
	fingerprint := tls.GetFingerprint(config.Fingerprint)
	if fingerprint == nil {
		return nil, errors.New("REALITY: failed to get fingerprint").AtError()
	}
	uConn.UConn = utls.UClient(c, utlsConfig, *fingerprint)
	{
		uConn.BuildHandshakeState()
		hello := uConn.HandshakeState.Hello
		hello.SessionId = make([]byte, 32)
		copy(hello.Raw[39:], hello.SessionId) // the fixed location of `Session ID`
		hello.SessionId[0] = core.Version_x
		hello.SessionId[1] = core.Version_y
		hello.SessionId[2] = core.Version_z
		hello.SessionId[3] = 0 // reserved
		binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
		copy(hello.SessionId[8:], config.ShortId)
		if config.Show {
			fmt.Printf("REALITY localAddr: %v\thello.SessionId[:16]: %v\n", localAddr, hello.SessionId[:16])
		}
		publicKey, err := ecdh.X25519().NewPublicKey(config.PublicKey)
		if err != nil {
			return nil, errors.New("REALITY: publicKey == nil")
		}
		ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
		if ecdhe == nil {
			ecdhe = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
		}
		if ecdhe == nil {
			return nil, errors.New("Current fingerprint ", uConn.ClientHelloID.Client, uConn.ClientHelloID.Version, " does not support TLS 1.3, REALITY handshake cannot establish.")
		}
		uConn.AuthKey, _ = ecdhe.ECDH(publicKey)
		if uConn.AuthKey == nil {
			return nil, errors.New("REALITY: SharedKey == nil")
		}
		if _, err := hkdf.New(sha256.New, uConn.AuthKey, hello.Random[:20], []byte("REALITY")).Read(uConn.AuthKey); err != nil {
			return nil, err
		}
		aead := crypto.NewAesGcm(uConn.AuthKey)
		if config.Show {
			fmt.Printf("REALITY localAddr: %v\tuConn.AuthKey[:16]: %v\tAEAD: %T\n", localAddr, uConn.AuthKey[:16], aead)
		}
		aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
		copy(hello.Raw[39:], hello.SessionId)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if config.Show {
		fmt.Printf("REALITY localAddr: %v\tuConn.Verified: %v\n", localAddr, uConn.Verified)
	}
	if !uConn.Verified {
		errors.LogError(ctx, "REALITY: received real certificate (potential MITM or redirection)")
		go func() {
			client := &http.Client{
				Transport: &http2.Transport{
					DialTLSContext: func(ctx context.Context, network, addr string, cfg *gotls.Config) (net.Conn, error) {
						if config.Show {
							fmt.Printf("REALITY localAddr: %v\tDialTLSContext\n", localAddr)
						}
						return uConn, nil
					},
				},
			}
			prefix := []byte("https://" + uConn.ServerName)
			maps.Lock()
			if maps.maps == nil {
				maps.maps = make(map[string]map[string]struct{})
			}
			paths := maps.maps[uConn.ServerName]
			if paths == nil {
				paths = make(map[string]struct{})
				paths[config.SpiderX] = struct{}{}
				maps.maps[uConn.ServerName] = paths
			}
			firstURL := string(prefix) + getPathLocked(paths)
			maps.Unlock()
			get := func(first bool) {
				var (
					req  *http.Request
					resp *http.Response
					err  error
					body []byte
				)
				if first {
					req, _ = http.NewRequest("GET", firstURL, nil)
				} else {
					maps.Lock()
					req, _ = http.NewRequest("GET", string(prefix)+getPathLocked(paths), nil)
					maps.Unlock()
				}
				if req == nil {
					return
				}
				utils.TryDefaultHeadersWith(req.Header, "nav")
				if first && config.Show {
					fmt.Printf("REALITY localAddr: %v\treq.UserAgent(): %v\n", localAddr, req.UserAgent())
				}
				times := 1
				if !first {
					times = int(crypto.RandBetween(config.SpiderY[4], config.SpiderY[5]))
				}
				for j := 0; j < times; j++ {
					if !first && j == 0 {
						req.Header.Set("Referer", firstURL)
					}
					req.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", int(crypto.RandBetween(config.SpiderY[0], config.SpiderY[1])))})
					if resp, err = client.Do(req); err != nil {
						break
					}
					defer resp.Body.Close()
					req.Header.Set("Referer", req.URL.String())
					if body, err = io.ReadAll(resp.Body); err != nil {
						break
					}
					maps.Lock()
					for _, m := range href.FindAllSubmatch(body, -1) {
						m[1] = bytes.TrimPrefix(m[1], prefix)
						if !bytes.Contains(m[1], dot) {
							paths[string(m[1])] = struct{}{}
						}
					}
					req.URL.Path = getPathLocked(paths)
					if config.Show {
						fmt.Printf("REALITY localAddr: %v\treq.Referer(): %v\n", localAddr, req.Referer())
						fmt.Printf("REALITY localAddr: %v\tlen(body): %v\n", localAddr, len(body))
						fmt.Printf("REALITY localAddr: %v\tlen(paths): %v\n", localAddr, len(paths))
					}
					maps.Unlock()
					if !first {
						time.Sleep(time.Duration(crypto.RandBetween(config.SpiderY[6], config.SpiderY[7])) * time.Millisecond) // interval
					}
				}
			}
			get(true)
			concurrency := int(crypto.RandBetween(config.SpiderY[2], config.SpiderY[3]))
			for i := 0; i < concurrency; i++ {
				go get(false)
			}
			// Do not close the connection
		}()
		time.Sleep(time.Duration(crypto.RandBetween(config.SpiderY[8], config.SpiderY[9])) * time.Millisecond) // return
		return nil, errors.New("REALITY: processed invalid connection").AtWarning()
	}
	return uConn, nil
}

var (
	href = regexp.MustCompile(`href="([/h].*?)"`)
	dot  = []byte(".")
)

var maps struct {
	sync.Mutex
	maps map[string]map[string]struct{}
}

func getPathLocked(paths map[string]struct{}) string {
	stopAt := int(crypto.RandBetween(0, int64(len(paths)-1)))
	i := 0
	for s := range paths {
		if i == stopAt {
			return s
		}
		i++
	}
	return "/"
}
