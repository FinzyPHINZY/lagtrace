package diagnose

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func dnsQuery(id, server, rcode string, ms int64) observe.DNSMessage {
	q := observe.DNSMessage{ID: id, Server: server, Name: "www.example.test", DurationNS: ms * 1_000_000, Transport: "udp"}
	if rcode == "" {
		q.Error = &observe.ErrorInfo{Category: observe.ErrorDNSTimeout}
	} else {
		q.Rcode = &rcode
	}
	return q
}

func dnsReport(lookups ...observe.DNSLookup) *observe.DNSReport {
	return &observe.DNSReport{Target: "www.example.test", Name: "www.example.test", Lookups: lookups}
}

func TestEvaluateDNS(t *testing.T) {
	const one, two = "10.0.0.1:53", "10.0.0.2:53"
	lookup := func(qtype, outcome string, queries ...observe.DNSMessage) observe.DNSLookup {
		return observe.DNSLookup{Type: qtype, Outcome: outcome, Server: queries[len(queries)-1].Server, Queries: queries}
	}
	truncated := dnsQuery("q1", one, "", 10)
	truncated.Truncated = true
	dangling := lookup("A", "nxdomain", dnsQuery("q1", one, "NXDOMAIN", 9))
	dangling.CNAMEChain = []observe.DNSRecord{{Name: "www.example.test", Type: "CNAME", Value: "gone.example.test"}}
	for _, tc := range []struct {
		name    string
		report  *observe.DNSReport
		want    []string
		summary string
	}{
		{"healthy", dnsReport(lookup("A", "answered", dnsQuery("q1", one, "NOERROR", 12)), lookup("AAAA", "no_records", dnsQuery("q2", one, "NOERROR", 12))), []string{}, ""},
		{"nxdomain", dnsReport(lookup("A", "nxdomain", dnsQuery("q1", one, "NXDOMAIN", 9)), lookup("AAAA", "nxdomain", dnsQuery("q2", one, "NXDOMAIN", 9))), []string{"dns.name_not_found:error"}, "10.0.0.1 says www.example.test does not exist"},
		{"dangling", dnsReport(dangling), []string{"dns.name_not_found:error"}, "10.0.0.1 says gone.example.test does not exist"},
		{"servfail", dnsReport(lookup("A", "servfail", dnsQuery("q1", one, "SERVFAIL", 9))), []string{"dns.server_failure:error"}, "SERVFAIL"},
		{"refused", dnsReport(lookup("A", "refused", dnsQuery("q1", one, "REFUSED", 9))), []string{"dns.server_failure:error"}, "REFUSED"},
		{"odd code", dnsReport(lookup("A", "failed", dnsQuery("q1", one, "NOTIMP", 9))), []string{"dns.server_failure:error"}, "NOTIMP"},
		{"silent", dnsReport(lookup("A", "no_response", dnsQuery("q1", one, "", 5000))), []string{"dns.no_response:error"}, "10.0.0.1 did not respond"},
		{"silent for one type", dnsReport(lookup("MX", "answered", dnsQuery("q1", one, "NOERROR", 9)), lookup("TXT", "no_response", dnsQuery("q2", one, "", 5000)), lookup("NS", "no_response", dnsQuery("q3", one, "", 5000))), []string{"dns.no_response:error"}, "10.0.0.1 did not answer the TXT and NS queries"},
		{"tcp blocked", dnsReport(lookup("TXT", "tcp_failed", truncated)), []string{"dns.no_response:error"}, "TCP"},
		{"second server", dnsReport(lookup("A", "answered", dnsQuery("q1", one, "", 2500), dnsQuery("q2", two, "NOERROR", 9))), []string{"dns.no_response:warning"}, "10.0.0.1 did not respond"},
		{"both fail", dnsReport(lookup("A", "no_response", dnsQuery("q1", one, "SERVFAIL", 9), dnsQuery("q2", two, "", 900))), []string{"dns.no_response:error", "dns.server_failure:error"}, ""},
		{"no records", dnsReport(lookup("MX", "no_records", dnsQuery("q1", one, "NOERROR", 9))), []string{"dns.no_records:info"}, "www.example.test has no MX records"},
		{"loop", dnsReport(lookup("A", "cname_loop", dnsQuery("q1", one, "NOERROR", 9))), []string{"dns.cname_loop:error"}, ""},
		{"slow", dnsReport(lookup("A", "answered", dnsQuery("q1", one, "NOERROR", 250))), []string{"dns.slow:warning"}, "250 ms"},
		{"cancelled", dnsReport(lookup("A", "cancelled", dnsQuery("q1", one, "", 50))), []string{}, ""},
		{"nothing asked", dnsReport(), []string{}, ""},
	} {
		findings := EvaluateDNS(tc.report)
		if got := ruleIDs(findings); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			continue
		}
		for _, f := range findings {
			if f.ID == "" || f.RuleVersion != 1 || f.Explanation == "" || len(f.Evidence) == 0 || len(f.Limitations) == 0 || len(f.Next) == 0 || !strings.HasPrefix(f.Next[0], "lagtrace dns www.example.test") {
				t.Errorf("%s: incomplete %+v", tc.name, f)
			}
		}
		if tc.summary != "" && !strings.Contains(findings[0].Summary, tc.summary) {
			t.Errorf("%s: summary %q", tc.name, findings[0].Summary)
		}
	}
	if EvaluateDNS(nil) == nil {
		t.Error("nil report returns nil findings")
	}
}

func TestEvaluateDNSNextCommandRepeatsTheLookup(t *testing.T) {
	failed := func(qtype string) observe.DNSLookup {
		return observe.DNSLookup{Type: qtype, Outcome: "no_response", Queries: []observe.DNSMessage{dnsQuery("q1", "10.0.0.1:53", "", 10)}}
	}
	mx := dnsReport(failed("MX"), failed("TXT"))
	if got := EvaluateDNS(mx)[0].Next[0]; got != "lagtrace dns www.example.test --type MX,TXT --resolver <another server>" {
		t.Errorf("next = %q", got)
	}
	reverse := dnsReport(failed("PTR"))
	reverse.Target, reverse.Name = "192.0.2.1", "1.2.0.192.in-addr.arpa"
	if got := EvaluateDNS(reverse)[0].Next[0]; got != "lagtrace dns --reverse 192.0.2.1 --resolver <another server>" {
		t.Errorf("next = %q", got)
	}
}

func TestEvaluateDNSCompared(t *testing.T) {
	const one, two, three = "1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"
	answer := func(id, server, qtype string, values ...string) observe.DNSLookup {
		l := observe.DNSLookup{Type: qtype, Server: server, Outcome: "answered", Queries: []observe.DNSMessage{dnsQuery(id, server, "NOERROR", 9)}}
		if len(values) == 0 {
			l.Outcome = "no_records"
		}
		for i, v := range values {
			l.Records = append(l.Records, observe.DNSRecord{Type: qtype, Value: v, TTL: uint32(i + len(id))})
		}
		return l
	}
	failure := func(id, server, outcome, rcode string) observe.DNSLookup {
		return observe.DNSLookup{Type: "A", Server: server, Outcome: outcome, Queries: []observe.DNSMessage{dnsQuery(id, server, rcode, 9)}}
	}
	for _, tc := range []struct {
		name    string
		lookups []observe.DNSLookup
		want    []string
		summary string
	}{
		{"same", []observe.DNSLookup{answer("q1", one, "A", "192.0.2.1", "192.0.2.2"), answer("q22", two, "A", "192.0.2.2", "192.0.2.1")}, []string{}, ""},
		{"same names", []observe.DNSLookup{answer("q1", one, "NS", "NS1.example.test"), answer("q2", two, "NS", "ns1.example.test")}, []string{}, ""},
		{"text case", []observe.DNSLookup{answer("q1", one, "TXT", `"Key"`), answer("q2", two, "TXT", `"key"`)}, []string{"dns.resolvers_disagree:info"}, "different TXT records"},
		{"records", []observe.DNSLookup{answer("q1", one, "A", "192.0.2.1"), answer("q2", two, "A", "192.0.2.2"), answer("q3", one, "AAAA"), answer("q4", two, "AAAA")}, []string{"dns.resolvers_disagree:info"}, "different A records"},
		{"one empty", []observe.DNSLookup{answer("q1", one, "A", "192.0.2.1"), answer("q2", two, "A")}, []string{"dns.resolvers_disagree:warning"}, "different results for A"},
		{"nxdomain", []observe.DNSLookup{answer("q1", one, "A", "192.0.2.1"), failure("q2", two, "nxdomain", "NXDOMAIN")}, []string{"dns.name_not_found:error", "dns.resolvers_disagree:warning"}, "8.8.8.8 says"},
		{"silent", []observe.DNSLookup{answer("q1", one, "A", "192.0.2.1"), failure("q2", two, "no_response", ""), answer("q3", three, "A", "192.0.2.1")}, []string{"dns.no_response:error"}, "8.8.8.8 did not respond"},
		{"none", []observe.DNSLookup{answer("q1", one, "MX"), answer("q2", two, "MX")}, []string{"dns.no_records:info"}, "has no MX records"},
	} {
		report := dnsReport(tc.lookups...)
		report.Source = "compared"
		report.Servers = []observe.DNSServer{{Address: one}, {Address: two}}
		findings := EvaluateDNS(report)
		if got := ruleIDs(findings); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			continue
		}
		if tc.summary != "" && !strings.Contains(findings[0].Summary, tc.summary) {
			t.Errorf("%s: summary %q", tc.name, findings[0].Summary)
		}
		for _, f := range findings {
			if strings.Contains(strings.ToLower(f.Summary+f.Explanation+f.Limitations[0]), "propagat") || len(f.Evidence) == 0 {
				t.Errorf("%s: %+v", tc.name, f)
			}
			if strings.Contains(f.Next[0], "<") || (f.RuleID == "dns.resolvers_disagree" && !strings.Contains(f.Next[0], "--compare-resolvers 1.1.1.1,8.8.8.8")) {
				t.Errorf("%s: next %q", tc.name, f.Next[0])
			}
		}
	}
}

func TestEvaluateDNSSystemDiffers(t *testing.T) {
	const server = "10.0.0.1:53"
	lookup := func(outcome, rcode string, values ...string) observe.DNSLookup {
		l := observe.DNSLookup{Type: "A", Server: server, Outcome: outcome, Queries: []observe.DNSMessage{dnsQuery("q1", server, rcode, 9)}}
		for _, v := range values {
			l.Records = append(l.Records, observe.DNSRecord{Type: "A", Value: v})
		}
		return l
	}
	system := func(outcome string, addresses ...string) *observe.SystemLookup {
		s := &observe.SystemLookup{ID: "sys_1", Outcome: outcome}
		for _, a := range addresses {
			s.Addresses = append(s.Addresses, netip.MustParseAddr(a))
		}
		return s
	}
	for _, tc := range []struct {
		name    string
		dns     observe.DNSLookup
		system  *observe.SystemLookup
		differs string
	}{
		{"same", lookup("answered", "NOERROR", "192.0.2.1"), system("answered", "192.0.2.1"), ""},
		{"one shared", lookup("answered", "NOERROR", "192.0.2.1", "192.0.2.2"), system("answered", "192.0.2.2", "192.0.2.3"), ""},
		{"nothing shared", lookup("answered", "NOERROR", "192.0.2.1"), system("answered", "127.0.0.1"), "different addresses"},
		{"system only", lookup("nxdomain", "NXDOMAIN"), system("answered", "127.0.0.1"), "but the DNS server did not"},
		{"dns only", lookup("answered", "NOERROR", "192.0.2.1"), system("not_found"), "but the system lookup did not"},
		{"both missing", lookup("nxdomain", "NXDOMAIN"), system("not_found"), ""},
		{"both failing", lookup("servfail", "SERVFAIL"), system("no_response"), ""},
		{"cancelled", lookup("answered", "NOERROR", "192.0.2.1"), system("cancelled"), ""},
		{"not run", lookup("answered", "NOERROR", "192.0.2.1"), nil, ""},
	} {
		report := dnsReport(tc.dns)
		report.SystemLookup = tc.system
		var found *observe.Finding
		for _, f := range EvaluateDNS(report) {
			if f.RuleID == "dns.system_differs" {
				found = &f
			}
		}
		if (found != nil) != (tc.differs != "") {
			t.Errorf("%s: finding %+v", tc.name, found)
			continue
		}
		if found != nil && (!strings.Contains(found.Summary, tc.differs) || found.Severity != "warning" || !slices.Contains(found.Evidence, "sys_1") || !strings.Contains(found.Explanation, "hosts file")) {
			t.Errorf("%s: %+v", tc.name, found)
		}
	}
}

func TestEvaluateDNSComparedSlowServer(t *testing.T) {
	const slow = "8.8.8.8:53"
	report := dnsReport(observe.DNSLookup{Type: "MX", Server: slow, Outcome: "answered", Queries: []observe.DNSMessage{dnsQuery("q1", slow, "NOERROR", 300)}})
	report.Source = "compared"
	if got := EvaluateDNS(report)[0].Next[0]; got != "lagtrace dns www.example.test --type MX --resolver 8.8.8.8" {
		t.Errorf("next = %q", got)
	}
}
