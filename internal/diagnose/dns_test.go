package diagnose

import (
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
