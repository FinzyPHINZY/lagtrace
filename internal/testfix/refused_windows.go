//go:build windows

package testfix

import (
	"errors"
	"net/netip"
	"syscall"
)

func boundSocket() (netip.AddrPort, func(), error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	release := func() { _ = syscall.Closesocket(fd) }
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		release()
		return netip.AddrPort{}, nil, err
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		release()
		return netip.AddrPort{}, nil, err
	}
	addr, ok := loopbackAddr(sa)
	if !ok {
		release()
		return netip.AddrPort{}, nil, errors.New("unexpected socket address")
	}
	return addr, release, nil
}
