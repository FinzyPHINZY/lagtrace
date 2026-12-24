package dnsprobe

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestParseResolvConf(t *testing.T) {
	for _, tc := range []struct {
		text string
		want []string
	}{
		{"# comment\nsearch corp.test\nnameserver 127.0.0.53\noptions edns0 trust-ad\n", []string{"127.0.0.53:53"}},
		{"nameserver\t10.0.0.1 # office\r\nnameserver 10.0.0.1\nnameserver 2001:db8::53\n;nameserver 9.9.9.9\n", []string{"10.0.0.1:53", "[2001:db8::53]:53"}},
		{"nameserver fe80::1%eth0\n", []string{"[fe80::1%eth0]:53"}},
		{"nameserver 10.0.0.1\nnameserver 10.0.0.2\nnameserver 10.0.0.3\nnameserver 10.0.0.4\n", []string{"10.0.0.1:53", "10.0.0.2:53", "10.0.0.3:53"}},
		{"nameserver\nnameserver bogus\nnameservers 10.0.0.1", nil}, {"", nil},
	} {
		if got := parseResolvConf(strings.NewReader(tc.text)); !slices.Equal(got, tc.want) {
			t.Errorf("%q = %v, want %v", tc.text, got, tc.want)
		}
	}
}

func TestConfiguredServersOnThisMachine(t *testing.T) {
	servers, err := ConfiguredServers()
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) == 0 && os.Getenv("CI") != "" {
		t.Fatal("no configured DNS server found on a CI runner")
	}
	for _, server := range servers {
		if addr, err := netip.ParseAddrPort(server); err != nil || addr.Port() != 53 || strings.HasPrefix(server, "[fec0:0:0:ffff:") {
			t.Errorf("invalid server %q: %v", server, err)
		}
	}
}

func TestNormalizeServerAndLocal(t *testing.T) {
	for raw, want := range map[string]string{"1.1.1.1": "1.1.1.1:53", "1.1.1.1:5353": "1.1.1.1:5353", "::1": "[::1]:53", "[::1]:5353": "[::1]:5353", "dns.test": "dns.test:53"} {
		if got, err := ParseServer(raw); err != nil || got != want {
			t.Errorf("%q = %q %v", raw, got, err)
		}
	}
	for _, raw := range []string{"", ":53", "1.1.1.1:", "1.1.1.1:0", "1.1.1.1:99999", "https://dns.test/dns-query", "a b", "[::1"} {
		if got, err := ParseServer(raw); err == nil {
			t.Errorf("%q accepted as %q", raw, got)
		}
	}
	if !IsLocal("127.0.0.53:53") || !IsLocal("[::1]:53") || IsLocal("10.0.0.1:53") || IsLocal("dns.test:53") {
		t.Error("IsLocal is wrong")
	}
}

func TestParseResolvOptions(t *testing.T) {
	for _, tc := range []struct {
		text   string
		search []string
		ndots  int
	}{
		{"nameserver 1.1.1.1\nsearch a.example b.example\noptions ndots:5 timeout:2\n", []string{"a.example", "b.example"}, 5},
		{"nameserver 1.1.1.1\n", nil, 1},
		{"domain corp.example\nsearch x.example\n", []string{"x.example"}, 1},
		{"search x.example\ndomain corp.example\noptions ndots:99\n", []string{"corp.example"}, 15},
		{"options ndots:-3 ndots:bad\n", nil, 1},
		{"nameserver 127.0.0.53\nsearch .\n", nil, 1},
		{"search . corp.example\n", []string{"corp.example"}, 1},
	} {
		search, ndots := ParseResolvOptions(strings.NewReader(tc.text))
		if !slices.Equal(search, tc.search) || ndots != tc.ndots {
			t.Errorf("%q: got %v %d, want %v %d", tc.text, search, ndots, tc.search, tc.ndots)
		}
	}
}
