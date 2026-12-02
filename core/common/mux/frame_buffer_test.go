package mux_test

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// TestFrameMetadataDomainKept: metadata with domain addresses unmarshals
// right, and the parsed target and source stay intact after the buffers
// used to read them are used for other frames.
func TestFrameMetadataDomainKept(t *testing.T) {
	long := strings.Repeat("d", 200) + ".example"
	frames := []FrameMetadata{
		{SessionID: 1, SessionStatus: SessionStatusNew, Option: OptionData,
			Target: net.TCPDestination(net.DomainAddress("www.example.com"), 443)},
		{SessionID: 2, SessionStatus: SessionStatusNew,
			Target: net.UDPDestination(net.DomainAddress(long), 53),
			Inbound: &session.Inbound{
				Source: net.TCPDestination(net.DomainAddress("src.example"), 1),
				Local:  net.TCPDestination(net.ParseAddress("10.0.0.1"), 2),
			}},
		{SessionID: 3, SessionStatus: SessionStatusNew,
			Target: net.TCPDestination(net.ParseAddress("2001:db8::2"), 80)},
	}
	stream := buf.New()
	defer stream.Release()
	for i := range frames {
		if err := frames[i].WriteTo(stream); err != nil {
			t.Fatal(err)
		}
	}
	var got []*FrameMetadata
	for i := range frames {
		m := new(FrameMetadata)
		if err := m.Unmarshal(stream, frames[i].Inbound != nil); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	if !stream.IsEmpty() {
		t.Fatal("left bytes")
	}
	// Reuse the metadata buffers with other frames.
	for i := 0; i < 50; i++ {
		b := buf.New()
		f := FrameMetadata{SessionID: 9, SessionStatus: SessionStatusNew,
			Target: net.TCPDestination(net.DomainAddress(strings.Repeat("x", 250)), 9)}
		f.WriteTo(b)
		new(FrameMetadata).Unmarshal(b, false)
		b.Release()
	}
	for i, m := range got {
		if m.SessionID != frames[i].SessionID || m.Target != frames[i].Target {
			t.Fatalf("frame %d: %v want %v", i, m.Target, frames[i].Target)
		}
		if frames[i].Inbound != nil && (m.Inbound.Source != frames[i].Inbound.Source || m.Inbound.Local != frames[i].Inbound.Local) {
			t.Fatalf("frame %d inbound: %v %v", i, m.Inbound.Source, m.Inbound.Local)
		}
	}
}
