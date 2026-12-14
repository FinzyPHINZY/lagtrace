package tcpprobe

import (
	"net/netip"

	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
)

// Interleave returns a stable Happy Eyeballs order, preferring IPv6 when both
// families are available. IPv4-mapped IPv6 addresses are treated as IPv4.
func Interleave(addrs []netip.Addr, family dnsprobe.Family) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, addr := range addrs {
		if !addr.IsValid() {
			continue
		}
		normalized := addr.Unmap()
		switch {
		case normalized.Is4():
			if family != dnsprobe.FamilyIPv6 {
				v4 = append(v4, normalized)
			}
		case normalized.Is6():
			if family != dnsprobe.FamilyIPv4 {
				v6 = append(v6, normalized)
			}
		}
	}
	result := make([]netip.Addr, 0, len(v4)+len(v6))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v6) {
			result = append(result, v6[i])
		}
		if i < len(v4) {
			result = append(result, v4[i])
		}
	}
	return result
}
