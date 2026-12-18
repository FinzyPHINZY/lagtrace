package dnsprobe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func lookupFor(t *testing.T, timeout time.Duration, name, qtype string, servers ...string) observe.DNSLookup {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return Lookup(ctx, observe.NewClock(), &observe.IDGen{}, name, qtype, servers)
}

func closedPort(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().String()
}

func TestLookupRecordTypes(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"example.test": {Records: []string{
		"example.test. 300 IN A 192.0.2.1", "example.test. 300 IN AAAA 2001:db8::1", "example.test. 300 IN MX 10 mail.example.test.", `example.test. 60 IN TXT "v=spf1 -all" "\027[2J"`,
		"example.test. 300 IN NS ns1.example.test.", "example.test. 300 IN SOA ns1.example.test. admin.example.test. 7 3600 600 86400 60", "example.test. 300 IN SRV 1 2 5060 sip.example.test.", `example.test. 300 IN CAA 0 issue "ca.example.test"`, "example.test. 300 IN PTR host.example.test.",
	}}, "alias.test": {CNAME: "example.test"}})
	for qtype, want := range map[string]string{
		"A": "192.0.2.1", "AAAA": "2001:db8::1", "MX": "10 mail.example.test", "TXT": `"v=spf1 -all" "\027[2J"`, "NS": "ns1.example.test",
		"SOA": "ns1.example.test. admin.example.test. 7 3600 600 86400 60", "SRV": "1 2 5060 sip.example.test", "CAA": `0 issue "ca.example.test"`, "PTR": "host.example.test",
	} {
		got := lookupFor(t, 3*time.Second, "example.test", qtype, server.Addr())
		if got.Outcome != "answered" || got.Error != nil || len(got.Records) != 1 || got.Records[0].Value != want || got.Records[0].Type != qtype || got.Records[0].Name != "example.test" || got.Records[0].TTL == 0 {
			t.Errorf("%s: %+v", qtype, got)
			continue
		}
		q := got.Queries[0]
		if len(got.Queries) != 1 || q.Transport != "udp" || q.Server != server.Addr() || q.Rcode == nil || *q.Rcode != "NOERROR" || q.Flags == nil || !q.Flags.Authoritative || q.DurationNS <= 0 || q.ID == "" {
			t.Errorf("%s query: %+v", qtype, q)
		}
	}
	cname := lookupFor(t, 3*time.Second, "alias.test", "CNAME", server.Addr())
	if cname.Outcome != "answered" || len(cname.Records) != 1 || cname.Records[0].Value != "example.test" || len(cname.CNAMEChain) != 0 {
		t.Errorf("CNAME: %+v", cname)
	}
}

func TestLookupFollowsCNAMEs(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{
		"www.test": {CNAME: "cdn.test"}, "cdn.test": {CNAME: "origin.test"}, "origin.test": {A: []string{"192.0.2.1"}},
		"whole.test":    {Records: []string{"whole.test. 30 IN CNAME mid.test.", "mid.test. 30 IN CNAME end.test.", "end.test. 30 IN A 192.0.2.9"}},
		"dangling.test": {CNAME: "missing.test"}, "loop.test": {CNAME: "pool.test"}, "pool.test": {CNAME: "loop.test"}, "self.test": {CNAME: "SELF.test"},
	})
	for _, tc := range []struct {
		name, outcome    string
		chain, questions int
	}{{"www.test", "answered", 2, 3}, {"whole.test", "answered", 2, 1}, {"dangling.test", "nxdomain", 1, 2}, {"loop.test", "cname_loop", 2, 2}, {"self.test", "cname_loop", 1, 1}} {
		got := lookupFor(t, 3*time.Second, tc.name, "A", server.Addr())
		if got.Outcome != tc.outcome || len(got.CNAMEChain) != tc.chain || len(got.Queries) != tc.questions {
			t.Errorf("%s: outcome %s chain %v questions %d", tc.name, got.Outcome, got.CNAMEChain, len(got.Queries))
		}
	}
}

func TestLookupLongCNAMEChain(t *testing.T) {
	zone := map[string]testfix.DNSAnswer{}
	for i := 0; i < 20; i++ {
		zone["n"+string(rune('a'+i))+".test"] = testfix.DNSAnswer{CNAME: "n" + string(rune('a'+i+1)) + ".test"}
	}
	server := testfix.NewDNSServer(t, zone)
	if got := lookupFor(t, 3*time.Second, "na.test", "A", server.Addr()); got.Outcome != "cname_loop" || len(got.CNAMEChain) != 16 || got.Error == nil {
		t.Fatalf("outcome %s chain %d error %v", got.Outcome, len(got.CNAMEChain), got.Error)
	}
}

func TestLookupFailures(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{
		"v4only.test": {A: []string{"192.0.2.1"}}, "broken.test": {Rcode: dns.RcodeServerFailure}, "refused.test": {Rcode: dns.RcodeRefused}, "odd.test": {Rcode: dns.RcodeNotImplemented}, "silent.test": {Drop: true},
	})
	for _, tc := range []struct {
		name, qtype, server, outcome string
		category                     observe.ErrorCategory
	}{
		{"v4only.test", "AAAA", server.Addr(), "no_records", ""}, {"missing.test", "A", server.Addr(), "nxdomain", observe.ErrorDNSNXDomain}, {"broken.test", "A", server.Addr(), "servfail", observe.ErrorDNSServfail},
		{"refused.test", "A", server.Addr(), "refused", observe.ErrorDNSFailure}, {"odd.test", "A", server.Addr(), "failed", observe.ErrorDNSFailure},
		{"silent.test", "A", server.Addr(), "no_response", observe.ErrorDNSTimeout}, {"v4only.test", "A", closedPort(t), "no_response", ""},
	} {
		got := lookupFor(t, 300*time.Millisecond, tc.name, tc.qtype, tc.server)
		category := observe.ErrorCategory("")
		if got.Error != nil {
			category = got.Error.Category
		}
		if got.Outcome != tc.outcome || (tc.category != "" && category != tc.category) || len(got.Records) != 0 || (tc.outcome == "no_records") != (got.Error == nil) {
			t.Errorf("%s: outcome %s error %+v", tc.name, got.Outcome, got.Error)
		}
	}
}

func TestLookupTruncatedUsesTCP(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"big.test": {A: []string{"192.0.2.1"}, Truncate: true}})
	got := lookupFor(t, 3*time.Second, "big.test", "A", server.Addr())
	if got.Outcome != "answered" || len(got.Queries) != 1 || got.Queries[0].Transport != "tcp" || !got.Queries[0].Truncated {
		t.Fatalf("%+v", got)
	}
}

func udpOnlyServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			req := new(dns.Msg)
			if req.Unpack(buffer[:n]) != nil {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Truncated = true
			if packed, err := resp.Pack(); err == nil {
				_, _ = conn.WriteTo(packed, from)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return conn.LocalAddr().String()
}

func TestLookupTCPBlocked(t *testing.T) {
	got := lookupFor(t, time.Second, "big.test", "A", udpOnlyServer(t))
	if got.Outcome != "tcp_failed" || got.Error == nil || !strings.Contains(got.Error.Message, "TCP") || !got.Queries[0].Truncated {
		t.Fatalf("%+v", got)
	}
}

func TestLookupTriesNextServer(t *testing.T) {
	good := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {A: []string{"192.0.2.1"}}, "alias.test": {CNAME: "a.test"}})
	bad := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {Rcode: dns.RcodeServerFailure}, "alias.test": {Rcode: dns.RcodeRefused}})
	silent := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {Drop: true}})
	empty := testfix.NewDNSServer(t, nil)
	for name, tc := range map[string]struct {
		name    string
		servers []string
		outcome string
		queries int
		server  string
	}{
		"servfail": {"a.test", []string{bad.Addr(), good.Addr()}, "answered", 2, good.Addr()}, "refused then alias": {"alias.test", []string{bad.Addr(), good.Addr()}, "answered", 3, good.Addr()},
		"timeout": {"a.test", []string{silent.Addr(), good.Addr()}, "answered", 2, good.Addr()}, "nothing listening": {"a.test", []string{closedPort(t), good.Addr()}, "answered", 2, good.Addr()},
		"nxdomain is final": {"a.test", []string{empty.Addr(), good.Addr()}, "nxdomain", 1, empty.Addr()}, "all fail": {"a.test", []string{bad.Addr(), silent.Addr()}, "no_response", 2, silent.Addr()},
	} {
		t.Run(name, func(t *testing.T) {
			got := lookupFor(t, 800*time.Millisecond, tc.name, "A", tc.servers...)
			if got.Outcome != tc.outcome || len(got.Queries) != tc.queries || got.Server != tc.server {
				t.Fatalf("outcome %s queries %d server %s: %+v", got.Outcome, len(got.Queries), got.Server, got)
			}
		})
	}
}

func TestLookupCancelled(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"silent.test": {Drop: true}})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	got := Lookup(ctx, observe.NewClock(), &observe.IDGen{}, "silent.test", "A", []string{server.Addr(), server.Addr()})
	if got.Outcome != "cancelled" || len(got.Queries) != 1 || got.Error == nil || got.Error.Category != observe.ErrorCancelled {
		t.Fatalf("%+v", got)
	}
}
