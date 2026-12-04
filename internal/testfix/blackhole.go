package testfix

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// Most kernels allow listen to shrink an existing accept queue. Infer the
// descriptor type from syscall.Listen (int on Unix, syscall.Handle on Windows).
func shrinkQueue[FD ~int | ~uintptr](listen func(FD, int) error, fd uintptr) error {
	return listen(FD(fd), 1)
}

func BlackholeAddr(t *testing.T) netip.AddrPort {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err == nil {
		t.Cleanup(func() { _ = listener.Close() })
		raw, err := listener.SyscallConn()
		if err == nil {
			var listenErr error
			err = raw.Control(func(fd uintptr) { listenErr = shrinkQueue(syscall.Listen, fd) })
			if err == nil && listenErr == nil {
				addr := listener.Addr().(*net.TCPAddr).AddrPort()
				// Hold connected clients and leave the accept queue undrained.
				for range 16 {
					c, err := net.DialTimeout("tcp4", addr.String(), 150*time.Millisecond)
					if err != nil {
						var netErr net.Error
						if errors.As(err, &netErr) && netErr.Timeout() {
							return addr
						}
						break
					}
					t.Cleanup(func() { _ = c.Close() })
				}
			}
		}
	}
	addr := netip.MustParseAddrPort("192.0.2.1:9")
	c, err := net.DialTimeout("tcp4", addr.String(), 2*time.Second)
	if c != nil {
		_ = c.Close()
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Skipf("cannot create a local blackhole and TEST-NET-1 probe did not time out: %v", err)
	}
	return addr
}
