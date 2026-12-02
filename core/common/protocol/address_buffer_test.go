package protocol_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	. "github.com/xtls/xray-core/common/protocol"
)

// TestAddressPortNilBufferRoundTrip: with no buffer given, every address
// family and the longest domain round trip, in either order, and what is
// returned does not change when the parser's buffer is used again.
func TestAddressPortNilBufferRoundTrip(t *testing.T) {
	opts := []AddressOption{
		AddressFamilyByte(0x01, net.AddressFamilyIPv4),
		AddressFamilyByte(0x03, net.AddressFamilyDomain),
		AddressFamilyByte(0x04, net.AddressFamilyIPv6),
	}
	parsers := map[string]AddressSerializer{
		"portFirst": NewAddressParser(append(opts, PortThenAddress())...),
		"portLast":  NewAddressParser(opts...),
	}
	addrs := []net.Address{
		net.ParseAddress("1.2.3.4"),
		net.ParseAddress("2001:db8::1"),
		net.DomainAddress("example.com"),
		net.DomainAddress(strings.Repeat("a", 255)),
	}
	for name, p := range parsers {
		var got []net.Address
		for i, a := range addrs {
			var w bytes.Buffer
			if err := p.WriteAddressPort(&w, a, net.Port(1000+i)); err != nil {
				t.Fatal(err)
			}
			w.WriteString("next")
			r := bytes.NewReader(w.Bytes())
			addr, port, err := p.ReadAddressPort(nil, r)
			if err != nil {
				t.Fatal(name, err)
			}
			if addr.String() != a.String() || port != net.Port(1000+i) {
				t.Fatal(name, addr, port)
			}
			if r.Len() != 4 {
				t.Fatal(name, "read past the address")
			}
			got = append(got, addr)
		}
		// Overwrite the pooled buffers with other domains.
		for i := 0; i < 100; i++ {
			var w bytes.Buffer
			p.WriteAddressPort(&w, net.DomainAddress(strings.Repeat("z", 200)), 1)
			p.ReadAddressPort(nil, &w)
		}
		for i, a := range addrs {
			if got[i].String() != a.String() {
				t.Fatal(name, "returned address changed:", got[i])
			}
		}
		// A too-long read into a given buffer still errors as before.
		b := buf.New()
		var w bytes.Buffer
		p.WriteAddressPort(&w, addrs[3], 1)
		if _, _, err := p.ReadAddressPort(b, &w); err != nil {
			t.Fatal(err)
		}
		b.Release()
	}
}
