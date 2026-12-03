# Patched gVisor

Copy of gvisor.dev/gvisor v0.0.0-20260122175437-89a5d21be8f0 (only the packages this
repository builds, without tests), used through `replace` in go.mod and core/go.mod.

Patch (pkg/tcpip/transport/tcp/protocol.go): `NewProtocolWithProcessors(n)`, a TCP
protocol factory with n segment processor goroutines instead of one per GOMAXPROCS.
NewProtocol, NewProtocolCUBIC and NewProtocolProbe are unchanged.

Used by core/proxy/openvpn/netstack (TCPProcessors = 2): each OpenVPN session owns a
private stack, and one processor per CPU per session made the processors' queue locks
take all CPU on many-core servers (88 cores x 2,000 sessions = ~160,000 processors).

To update gVisor: bump the version in both go.mod files, copy the new module's used
packages here again (go list -deps), and re-apply the patch.
