package testfix

import (
	"net/netip"
	"syscall"
	"testing"
)

func RefusedAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	addr, release, err := boundSocket()
	if err != nil {
		t.Fatalf("bind a socket without listening: %v", err)
	}
	t.Cleanup(release)
	return addr
}

func loopbackAddr(sa syscall.Sockaddr) (netip.AddrPort, bool) {
	in4, ok := sa.(*syscall.SockaddrInet4)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(netip.AddrFrom4(in4.Addr), uint16(in4.Port)), true
}
