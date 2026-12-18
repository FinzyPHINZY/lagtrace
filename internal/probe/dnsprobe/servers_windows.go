package dnsprobe

import (
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const loopbackInterface = 24

var placeholderServers = netip.MustParsePrefix("fec0:0:0:ffff::/64")

// ConfiguredServers returns the DNS servers of active adapters, lowest interface metric first.
func ConfiguredServers() ([]string, error) {
	first, err := adapters()
	if err != nil {
		return nil, err
	}
	type candidate struct {
		server string
		metric uint32
	}
	var found []candidate
	for adapter := first; adapter != nil; adapter = adapter.Next {
		if adapter.OperStatus != windows.IfOperStatusUp || adapter.IfType == loopbackInterface {
			continue
		}
		for entry := adapter.FirstDnsServerAddress; entry != nil; entry = entry.Next {
			sockaddr, err := entry.Address.Sockaddr.Sockaddr()
			if err != nil {
				continue
			}
			switch address := sockaddr.(type) {
			case *syscall.SockaddrInet4:
				found = append(found, candidate{netip.AddrPortFrom(netip.AddrFrom4(address.Addr), 53).String(), adapter.Ipv4Metric})
			case *syscall.SockaddrInet6:
				ip := netip.AddrFrom16(address.Addr)
				if placeholderServers.Contains(ip) {
					continue
				}
				if ip.IsLinkLocalUnicast() && address.ZoneId != 0 {
					ip = ip.WithZone(strconv.Itoa(int(address.ZoneId)))
				}
				found = append(found, candidate{netip.AddrPortFrom(ip, 53).String(), adapter.Ipv6Metric})
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].metric < found[j].metric })
	var servers []string
	for _, c := range found {
		if len(servers) < maxServers && !slices.Contains(servers, c.server) {
			servers = append(servers, c.server)
		}
	}
	return servers, nil
}

func adapters() (*windows.IpAdapterAddresses, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(16 << 10)
	for range 4 {
		buffer := make([]uint64, (size+7)/8)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		switch {
		case err == nil:
			return first, nil
		case errors.Is(err, windows.ERROR_NO_DATA):
			return nil, nil
		case !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW):
			return nil, err
		}
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}
