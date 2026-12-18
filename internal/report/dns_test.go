package report

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func dnsMessage(id, name, qtype, server, rcode string, ms int64) observe.DNSMessage {
	m := observe.DNSMessage{ID: id, Name: name, Type: qtype, Server: server, Transport: "udp", DurationNS: ms * 1_000_000, Answer: []observe.DNSRecord{}, Authority: []observe.DNSRecord{}, Additional: []observe.DNSRecord{}}
	if rcode == "" {
		m.Error = &observe.ErrorInfo{Category: observe.ErrorDNSTimeout, Phase: observe.PhaseDNS, Message: "no answer before the timeout"}
	} else {
		m.Rcode, m.Flags = &rcode, &observe.DNSFlags{RecursionAvailable: true}
	}
	return m
}

func testDNSReport() *observe.DNSReport {
	const server = "127.0.0.53:53"
	alias := observe.DNSRecord{Name: "www.example.test", Type: "CNAME", TTL: 300, Value: "example.test"}
	address := observe.DNSRecord{Name: "example.test", Type: "A", TTL: 300, Value: "203.0.113.7"}
	second := observe.DNSRecord{Name: "example.test", Type: "A", TTL: 3700, Value: "203.0.113.8"}
	a, aaaa := dnsMessage("dns_1", "www.example.test", "A", server, "NOERROR", 12), dnsMessage("dns_2", "www.example.test", "AAAA", server, "NOERROR", 14)
	a.Answer = []observe.DNSRecord{alias, address, second}
	aaaa.Answer = []observe.DNSRecord{alias}
	aaaa.Authority = []observe.DNSRecord{{Name: "example.test", Type: "SOA", TTL: 60, Value: "ns1.example.test. admin.example.test. 7 3600 600 86400 60"}}
	return &observe.DNSReport{
		SchemaVersion: "1", Kind: "dns", Tool: observe.ToolInfo{Name: "lagtrace", Version: "test", Commit: "abc", Go: "go1.23"}, ID: "run_1", StartedAt: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC), DurationNS: 14_000_000,
		Target: "www.example.test", Name: "www.example.test", Status: "ok", Source: "configured", Vantage: observe.Vantage{OS: "linux", Arch: "amd64"}, Servers: []observe.DNSServer{{Address: server, Local: true}},
		Lookups: []observe.DNSLookup{
			{Type: "A", Server: server, Outcome: "answered", CNAMEChain: []observe.DNSRecord{alias}, Records: []observe.DNSRecord{address, second}, Queries: []observe.DNSMessage{a}},
			{Type: "AAAA", Server: server, Outcome: "no_records", CNAMEChain: []observe.DNSRecord{alias}, Records: []observe.DNSRecord{}, Queries: []observe.DNSMessage{aaaa}},
		},
		Notes: []string{}, Findings: []observe.Finding{},
	}
}

func failoverDNSReport() *observe.DNSReport {
	r := testDNSReport()
	const first, second = "10.0.0.1:53", "10.0.0.2:5353"
	r.Servers = []observe.DNSServer{{Address: first}, {Address: second}}
	r.Lookups = r.Lookups[:1]
	answer := r.Lookups[0].Queries[0]
	answer.Server, answer.ID, answer.Transport, answer.Truncated = second, "dns_2", "tcp", true
	r.Lookups[0].Server = second
	r.Lookups[0].Queries = []observe.DNSMessage{dnsMessage("dns_1", "www.example.test", "A", first, "", 2500), answer}
	r.Findings = []observe.Finding{{ID: "fnd_1", RuleID: "dns.no_response", RuleVersion: 1, Severity: "warning", Confidence: "high", Summary: "DNS server 10.0.0.1 did not respond", Explanation: "No answer arrived.", Evidence: []string{"dns_1"}, Limitations: []string{"Each server is asked once."}, Next: []string{"lagtrace dns www.example.test --resolver <another server>"}}}
	return r
}

func missingDNSReport() *observe.DNSReport {
	r := testDNSReport()
	r.Status, r.Source, r.Name, r.Target = "failed", "resolver", "gone", "gone"
	r.Servers = []observe.DNSServer{{Address: "[2001:db8::53]:53"}}
	r.Error = &observe.ErrorInfo{Category: observe.ErrorDNSNXDomain, Phase: observe.PhaseDNS, Message: "DNS response: NXDOMAIN"}
	r.Notes = []string{"This name has no dot."}
	q := dnsMessage("dns_1", "gone", "A", "[2001:db8::53]:53", "NXDOMAIN", 9)
	q.Error = r.Error
	r.Lookups = []observe.DNSLookup{{Type: "A", Server: q.Server, Outcome: "nxdomain", CNAMEChain: []observe.DNSRecord{}, Records: []observe.DNSRecord{}, Queries: []observe.DNSMessage{q}, Error: r.Error}}
	return r
}

func unconfiguredDNSReport() *observe.DNSReport {
	r := testDNSReport()
	r.Status, r.Servers, r.Lookups = "failed", []observe.DNSServer{}, []observe.DNSLookup{}
	r.Error = &observe.ErrorInfo{Category: observe.ErrorDNSFailure, Phase: observe.PhaseDNS, Message: "no DNS server is configured on this computer; choose one with --resolver"}
	return r
}

func comparedDNSReport() *observe.DNSReport {
	r := testDNSReport()
	const one, two = "1.1.1.1:53", "[2001:4860:4860::8888]:53"
	r.Source, r.Status, r.Servers = "compared", "failed", []observe.DNSServer{{Address: one}, {Address: two}}
	first := r.Lookups[0]
	first.Server, first.Queries[0].Server = one, one
	q := dnsMessage("dns_2", "www.example.test", "A", two, "NXDOMAIN", 19)
	q.Error = &observe.ErrorInfo{Category: observe.ErrorDNSNXDomain, Phase: observe.PhaseDNS, Message: "DNS response: NXDOMAIN"}
	r.Error = q.Error
	r.Lookups = []observe.DNSLookup{first, {Type: "A", Server: two, Outcome: "nxdomain", CNAMEChain: []observe.DNSRecord{}, Records: []observe.DNSRecord{}, Queries: []observe.DNSMessage{q}, Error: q.Error}}
	return r
}

func systemDiffersDNSReport() *observe.DNSReport {
	r := testDNSReport()
	r.SystemLookup = &observe.SystemLookup{ID: "sys_1", DurationNS: 400_000, Outcome: "answered", Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	r.Findings = []observe.Finding{{ID: "fnd_1", RuleID: "dns.system_differs", RuleVersion: 1, Severity: "warning", Confidence: "medium", Summary: "The system lookup and the DNS server returned different addresses", Explanation: "Check the hosts file.", Evidence: []string{"dns_1", "sys_1"}, Limitations: []string{"One lookup each."}, Next: []string{"lagtrace dns www.example.test"}}}
	return r
}

func renderDNS(t *testing.T, r *observe.DNSReport, style string, width int) string {
	t.Helper()
	var b bytes.Buffer
	var err error
	if style == "styled" {
		err = WriteDNSStyled(&b, r, StyledOptions{Color: true, Width: width})
	} else {
		err = WriteDNSHuman(&b, r, HumanOptions{Verbose: style == "verbose", Quiet: style == "quiet", Width: width})
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestDNSGoldens(t *testing.T) {
	for name, tc := range map[string]struct {
		report *observe.DNSReport
		style  string
	}{
		"answered.human": {testDNSReport(), "human"}, "answered.styled": {testDNSReport(), "styled"}, "verbose.human": {testDNSReport(), "verbose"},
		"failover.human": {failoverDNSReport(), "human"}, "failover.styled": {failoverDNSReport(), "styled"}, "quiet.human": {failoverDNSReport(), "quiet"},
		"compared.human": {comparedDNSReport(), "human"}, "compared.styled": {comparedDNSReport(), "styled"}, "system.human": {systemDiffersDNSReport(), "human"},
		"missing.human": {missingDNSReport(), "human"}, "unconfigured.human": {unconfiguredDNSReport(), "human"},
	} {
		t.Run(name, func(t *testing.T) {
			got := renderDNS(t, tc.report, tc.style, 90)
			path := filepath.Join("testdata", "dns_"+name+".golden")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(path, []byte(got), 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
				t.Errorf("output differs from %s:\n%s", path, got)
			}
		})
	}
}

func TestDNSHumanContent(t *testing.T) {
	for name, tc := range map[string]struct {
		report *observe.DNSReport
		style  string
		want   []string
		not    string
	}{
		"answered":     {testDNSReport(), "human", []string{"www.example.test · asked 127.0.0.53 (system DNS server, local cache or forwarder)", "www.example.test → example.test", "203.0.113.7", "TTL 5m", "TTL 1h 1m 40s", "no records", "12 ms"}, "SOA"},
		"verbose":      {testDNSReport(), "verbose", []string{"SOA", "recursion available", "over UDP"}, "\x1b"},
		"failover":     {failoverDNSReport(), "human", []string{"asked 10.0.0.1, then 10.0.0.2:5353 (system DNS servers)", "no response", "over TCP"}, "\x1b"},
		"compared":     {comparedDNSReport(), "human", []string{"www.example.test · compared 1.1.1.1 and 2001:4860:4860::8888", "A      1.1.1.1                203.0.113.7", "2001:4860:4860::8888   name does not exist (NXDOMAIN)"}, "asked"},
		"system":       {systemDiffersDNSReport(), "human", []string{"System lookup", "127.0.0.1"}, "\x1b"},
		"missing":      {missingDNSReport(), "human", []string{"gone · asked 2001:db8::53 (chosen with --resolver)", "name does not exist (NXDOMAIN)", "Note: This name has no dot."}, "Error:"},
		"unconfigured": {unconfiguredDNSReport(), "human", []string{"Error: no DNS server is configured on this computer; choose one with --resolver"}, "asked"},
	} {
		got := renderDNS(t, tc.report, tc.style, 90)
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in\n%s", name, want, got)
			}
		}
		if strings.Contains(got, tc.not) {
			t.Errorf("%s: unexpected %q in\n%s", name, tc.not, got)
		}
	}
	agrees := systemDiffersDNSReport()
	agrees.Findings = nil
	if got := renderDNS(t, agrees, "human", 90); strings.Contains(got, "System lookup") {
		t.Errorf("an agreeing system lookup is shown without --verbose:\n%s", got)
	}
	if got := renderDNS(t, agrees, "verbose", 90); !strings.Contains(got, "System lookup") {
		t.Errorf("--verbose hides the system lookup:\n%s", got)
	}
	if got := renderDNS(t, testDNSReport(), "human", 90); strings.Count(got, "→") != 1 {
		t.Errorf("the shared alias is repeated:\n%s", got)
	}
}

func TestDNSHostileAndLongText(t *testing.T) {
	r := testDNSReport()
	long := strings.Repeat("k", 400)
	r.Lookups[0].Records = []observe.DNSRecord{{Name: "x\x1b[2J", Type: "TXT", Value: "\x1b]0;owned\a\x1b[31m" + long}}
	r.Lookups[0].CNAMEChain[0].Value = "y\x1b[2J"
	r.Lookups[0].Queries[0].Answer[0].Value = "z\x1b[2J"
	for _, style := range []string{"human", "verbose", "styled"} {
		got := renderDNS(t, r, style, 40)
		if strings.Contains(got, "\x1b[2J") || strings.Contains(got, "\x1b]0") || strings.Contains(got, "\a") || strings.Contains(got, "\x1b[31m"+long) {
			t.Errorf("%s passes hostile sequences: %q", style, got)
		}
		if !strings.Contains(got, long) {
			t.Errorf("%s shortens a record value", style)
		}
	}
}

func TestDNSJSONValidatesAgainstSchema(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "api", "schema", "dns-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(contents, &doc); err != nil {
		t.Fatal(err)
	}
	const id = "https://github.com/FinzyPHINZY/lagtrace/api/schema/dns-v1.json"
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	empty := testDNSReport()
	empty.Status, empty.Error = "failed", &observe.ErrorInfo{Category: observe.ErrorDNSNoRecords, Phase: observe.PhaseDNS, Message: "none"}
	for name, r := range map[string]*observe.DNSReport{"answered": testDNSReport(), "failover": failoverDNSReport(), "compared": comparedDNSReport(), "system": systemDiffersDNSReport(), "missing": missingDNSReport(), "unconfigured": unconfiguredDNSReport(), "no records": empty} {
		var b bytes.Buffer
		if err := WriteDNSJSON(&b, r); err != nil {
			t.Fatal(err)
		}
		var output map[string]any
		if err := json.Unmarshal(b.Bytes(), &output); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(output); err != nil {
			t.Errorf("%s: %v\n%s", name, err, b.String())
		}
	}
}
