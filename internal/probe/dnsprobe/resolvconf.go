package dnsprobe

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
)

const maxServers = 3

func parseResolvConf(r io.Reader) []string {
	var servers []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() && len(servers) < maxServers {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		if server := net.JoinHostPort(addr.String(), "53"); !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	return servers
}
