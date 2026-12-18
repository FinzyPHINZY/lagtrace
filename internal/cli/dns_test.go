package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func dnsTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	setDefaultFlagEnv(t)
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetArgs(append([]string{"dns"}, args...))
	code := execute(cmd)
	return code, out.String(), errOut.String()
}

func TestParseDNSTarget(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		reverse bool
		want    string
	}{
		{"example.com", false, "example.com"}, {"example.com.", false, "example.com."}, {"_sip._tcp.example.com", false, "_sip._tcp.example.com"}, {"*.example.com", false, "*.example.com"}, {"localhost", false, "localhost"}, {".", false, "."},
		{"bücher.example", false, "xn--bcher-kva.example"}, {"192.0.2.1", true, "1.2.0.192.in-addr.arpa"}, {"2001:db8::1", true, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"}, {"::ffff:192.0.2.1", true, "1.2.0.192.in-addr.arpa"},
	} {
		if got, err := ParseDNSTarget(tc.raw, tc.reverse); err != nil || got != tc.want {
			t.Errorf("%q = %q %v", tc.raw, got, err)
		}
	}
	for _, raw := range []string{"", "a..b", "https://example.com", "example.com/path", "example.com:53", "exa mple.com", "a\x1b[2J", strings.Repeat("a", 64) + ".com", "user:pw-canary@example.com"} {
		if _, err := ParseDNSTarget(raw, false); err == nil {
			t.Errorf("%q was accepted", raw)
		} else if strings.Contains(err.Error(), "\x1b") || strings.Contains(err.Error(), "pw-canary") {
			t.Errorf("%q: unsafe error %q", raw, err)
		}
	}
	if _, err := ParseDNSTarget("192.0.2.1", false); err == nil || !strings.Contains(err.Error(), "--reverse") {
		t.Errorf("IP address without --reverse: %v", err)
	}
	for _, raw := range []string{"example.com", "fe80::1%eth0", ""} {
		if _, err := ParseDNSTarget(raw, true); err == nil {
			t.Errorf("--reverse accepted %q", raw)
		}
	}
}

func TestDNSCommand(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{
		"www.example.test": {A: []string{"192.0.2.1"}, Records: nil}, "mail.example.test": {Records: []string{"mail.example.test. 60 IN MX 10 mx.example.test.", `mail.example.test. 60 IN TXT "hello"`}},
		"1.2.0.192.in-addr.arpa": {Records: []string{"1.2.0.192.in-addr.arpa. 60 IN PTR www.example.test."}}, "broken.example.test": {Rcode: dns.RcodeServerFailure},
	})
	for _, tc := range []struct {
		name string
		args []string
		code int
		want []string
	}{
		{"default types", []string{"www.example.test"}, 0, []string{"192.0.2.1", "AAAA", "no records"}},
		{"types", []string{"--type", "mx,TXT", "--type", "mx", "mail.example.test"}, 0, []string{"10 mx.example.test", `"hello"`}},
		{"reverse", []string{"--reverse", "192.0.2.1"}, 0, []string{"PTR", "www.example.test"}},
		{"nxdomain", []string{"gone.example.test"}, 1, []string{"NXDOMAIN", "does not exist"}},
		{"servfail", []string{"broken.example.test"}, 1, []string{"SERVFAIL"}},
		{"no records", []string{"--type", "caa", "www.example.test"}, 1, []string{"has no CAA records"}},
	} {
		code, out, stderr := dnsTest(t, append([]string{"--resolver", server.Addr()}, tc.args...)...)
		if code != tc.code || stderr != "" {
			t.Errorf("%s: code %d stderr %q\n%s", tc.name, code, stderr, out)
		}
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q in\n%s", tc.name, want, out)
			}
		}
	}
	code, out, _ := dnsTest(t, "--resolver", server.Addr(), "--type", "mx,TXT,mx", "--format", "json", "mail.example.test")
	var doc struct {
		Kind, Status string
		Lookups      []struct{ Type string }
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 || doc.Kind != "dns" || doc.Status != "ok" || len(doc.Lookups) != 2 || doc.Lookups[0].Type != "MX" {
		t.Fatalf("code %d error %v doc %+v", code, err, doc)
	}
}

func TestDNSCommandInvalidInput(t *testing.T) {
	for _, args := range [][]string{{}, {"a.test", "b.test"}, {"--type", "BOGUS", "a.test"}, {"--type", "", "a.test"}, {"--type", "ANY", "a.test"}, {"--reverse", "--type", "A", "192.0.2.1"}, {"192.0.2.1"}, {"--reverse", "a.test"}, {"--timeout", "0s", "a.test"}, {"--resolver", "1.1.1.1:0", "a.test"}, {"--resolver", "", "a.test"}, {"--format", "xml", "a.test"}, {"--compare-resolvers", "1.1.1.1", "a.test"}, {"--compare-resolvers", "1.1.1.1,1.1.1.1:53", "a.test"}, {"--compare-resolvers", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5,6.6.6.6", "a.test"}, {"--compare-resolvers", "1.1.1.1,bad server", "a.test"}, {"--compare-resolvers", "", "a.test"}, {"--compare-resolvers", "1.1.1.1,8.8.8.8", "--resolver", "9.9.9.9", "a.test"}} {
		if code, out, stderr := dnsTest(t, args...); code != 2 || stderr == "" || out != "" {
			t.Errorf("args %v: code %d stderr %q output %q", args, code, stderr, out)
		}
	}
}

func TestDNSCommandCompares(t *testing.T) {
	one := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.example.test": {A: []string{"192.0.2.1"}}})
	two := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.example.test": {A: []string{"192.0.2.2"}}})
	empty := testfix.NewDNSServer(t, nil)
	for _, tc := range []struct {
		servers string
		code    int
		want    string
	}{{one.Addr() + "," + two.Addr(), 0, "different A records"}, {one.Addr() + "," + empty.Addr(), 1, "different results for A"}} {
		code, out, stderr := dnsTest(t, "--type", "A", "--compare-resolvers", tc.servers, "www.example.test")
		if code != tc.code || stderr != "" || !strings.Contains(out, tc.want) || !strings.Contains(out, "compared "+one.Addr()) {
			t.Errorf("code %d stderr %q\n%s", code, stderr, out)
		}
	}
}
