package dnsprobe

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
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

func ParseResolvOptions(r io.Reader) ([]string, int) {
	var search []string
	ndots := 1
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "search", "domain":
			search = nil
			for _, domain := range fields[1:] {
				if domain != "." {
					search = append(search, domain)
				}
			}
		case "options":
			for _, option := range fields[1:] {
				value, ok := strings.CutPrefix(option, "ndots:")
				if !ok {
					continue
				}
				n, err := strconv.Atoi(value)
				if err != nil || n < 0 {
					continue
				}
				ndots = min(n, 15)
			}
		}
	}
	return search, ndots
}
