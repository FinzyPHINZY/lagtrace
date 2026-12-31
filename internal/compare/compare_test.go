package compare

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

const ms = int64(time.Millisecond)

type timings map[observe.Phase][]int64

func run(target string, samples timings) *observe.Run {
	n := 0
	for _, values := range samples {
		n = max(n, len(values))
	}
	r := &observe.Run{SchemaVersion: "1", Tool: observe.ToolInfo{Name: "lagtrace", Version: "1.3.0"}, ID: "run_1", Target: target, Method: "GET", Status: "ok",
		Vantage: observe.Vantage{OS: "linux", Arch: "amd64", HostnameHash: "h"}, Aggregates: map[observe.Phase]observe.Aggregate{}, Findings: []observe.Finding{}}
	for i := 0; i < n; i++ {
		phases := map[observe.Phase]*observe.Observation{}
		for phase, values := range samples {
			phases[phase] = observe.Measured("obs_"+string(phase), phase, 0, values[i])
		}
		hop := observe.Hop{ID: "hop_1", URL: target, Phases: phases,
			DNS:             &observe.DNSResult{Path: "system", Server: "system", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, CNAMEChain: []string{}},
			ConnectAttempts: []observe.ConnectAttempt{{Family: "ipv4", Outcome: observe.ConnectConnected}},
			TLS:             &observe.TLSInfo{Version: "1.3", ALPN: "h2", Verified: true, Chain: []observe.CertSummary{{SHA256: "aa", Issuer: "CN=CA"}}},
			HTTP:            &observe.HTTPInfo{Protocol: "HTTP/2.0", Status: 200}}
		r.Samples = append(r.Samples, observe.Sample{Index: i + 1, Status: "ok", Hops: []observe.Hop{hop}})
	}
	for phase, values := range samples {
		lo, hi := values[0], values[0]
		for _, v := range values {
			lo, hi = min(lo, v), max(hi, v)
		}
		med := median(values)
		r.Aggregates[phase] = observe.Aggregate{Count: len(values), MinNS: &lo, MedianNS: &med, MaxNS: &hi}
	}
	return r
}

func median(values []int64) int64 {
	sorted := append([]int64{}, values...)
	for i := range sorted {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j] < sorted[i] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	return sorted[(len(sorted)-1)/2]
}

func timingFor(t *testing.T, timing []observe.CompareTiming, phase observe.Phase) observe.CompareTiming {
	t.Helper()
	for _, row := range timing {
		if row.Phase == phase {
			return row
		}
	}
	t.Fatalf("no timing for %s", phase)
	return observe.CompareTiming{}
}

func rowFor(t *testing.T, rows []observe.CompareRow, id string) observe.CompareRow {
	t.Helper()
	for _, row := range rows {
		if row.ID == id {
			return row
		}
	}
	t.Fatalf("no row %s", id)
	return observe.CompareRow{}
}

func ruleIDs(findings []observe.Finding) []string {
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func TestNotableRule(t *testing.T) {
	for _, tc := range []struct {
		name       string
		base, cand []int64
		notable    bool
		confidence string
	}{
		{"small delta", []int64{78 * ms, 80 * ms, 82 * ms}, []int64{97 * ms, 99 * ms, 101 * ms}, false, "high"},
		{"low ratio", []int64{79 * ms, 80 * ms, 81 * ms}, []int64{99 * ms, 100 * ms, 101 * ms}, false, "high"},
		{"notable", []int64{39 * ms, 40 * ms, 41 * ms}, []int64{59 * ms, 60 * ms, 61 * ms}, true, "high"},
		{"just under ratio", []int64{39 * ms, 40 * ms, 41 * ms}, []int64{59 * ms, 59*ms + 900_000, 61 * ms}, false, "high"},
		{"overlapping ranges", []int64{10 * ms, 40 * ms, 90 * ms}, []int64{50 * ms, 80 * ms, 120 * ms}, false, "high"},
		{"one sample", []int64{40 * ms}, []int64{80 * ms}, true, "low"},
		{"faster", []int64{59 * ms, 60 * ms, 61 * ms}, []int64{19 * ms, 20 * ms, 21 * ms}, true, "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, timing, _ := Compare(run("https://a.test/", timings{observe.PhaseTTFBWait: tc.base}), run("https://a.test/", timings{observe.PhaseTTFBWait: tc.cand}))
			got := timingFor(t, timing, observe.PhaseTTFBWait)
			if got.Notable != tc.notable || got.Confidence != tc.confidence {
				t.Fatalf("notable=%v confidence=%s, want %v %s", got.Notable, got.Confidence, tc.notable, tc.confidence)
			}
		})
	}
}

func TestTTFBOnlyExplanation(t *testing.T) {
	same := []int64{10 * ms, 11 * ms, 12 * ms}
	base := run("https://a.test/", timings{observe.PhaseDNS: same, observe.PhaseTCPConnect: same, observe.PhaseTLS: same, observe.PhaseTTFBWait: {79 * ms, 80 * ms, 81 * ms}, observe.PhaseTotal: {120 * ms, 121 * ms, 122 * ms}})
	cand := run("https://a.test/", timings{observe.PhaseDNS: same, observe.PhaseTCPConnect: same, observe.PhaseTLS: same, observe.PhaseTTFBWait: {890 * ms, 900 * ms, 910 * ms}, observe.PhaseTotal: {930 * ms, 940 * ms, 950 * ms}})
	_, _, findings := Compare(base, cand)
	if len(findings) != 1 || findings[0].RuleID != "compare.phase_slower" || findings[0].Severity != "warning" {
		t.Fatalf("findings %v", ruleIDs(findings))
	}
	if !strings.Contains(findings[0].Explanation, "server") || !strings.Contains(findings[0].Summary, "80 ms") || !strings.Contains(findings[0].Summary, "900 ms") {
		t.Fatalf("finding %+v", findings[0])
	}
}

func TestLowConfidenceSlowerIsInfo(t *testing.T) {
	_, _, findings := Compare(run("https://a.test/", timings{observe.PhaseDNS: {50 * ms}}), run("https://a.test/", timings{observe.PhaseDNS: {200 * ms}}))
	if len(findings) != 1 || findings[0].RuleID != "compare.phase_slower" || findings[0].Severity != "info" || findings[0].Confidence != "low" {
		t.Fatalf("findings %+v", findings)
	}
}

func TestFasterIsInfo(t *testing.T) {
	_, _, findings := Compare(run("https://a.test/", timings{observe.PhaseTTFBWait: {300 * ms}}), run("https://a.test/", timings{observe.PhaseTTFBWait: {100 * ms}}))
	if len(findings) != 1 || findings[0].RuleID != "compare.phase_faster" || findings[0].Severity != "info" {
		t.Fatalf("findings %+v", findings)
	}
}

func withEnv(r *observe.Run, servers ...string) *observe.Run {
	ndots := 1
	r.Environment = &observe.Environment{DNSServers: servers, DNSSearch: []string{}, DNSNdots: &ndots, HostsEntry: []string{}, ProxyEnv: []observe.ProxyVar{}, CASource: "system"}
	return r
}

func TestDNSDiffersWithEnvironment(t *testing.T) {
	base := withEnv(run("https://a.test/", timings{observe.PhaseTotal: {10 * ms}}), "10.0.0.2:53")
	cand := withEnv(run("https://a.test/", timings{observe.PhaseTotal: {10 * ms}}), "127.0.0.11:53")
	cand.Samples[0].Hops[0].DNS.Addrs = []netip.Addr{netip.MustParseAddr("172.18.0.5")}
	rows, _, findings := Compare(base, cand)
	if got := rowFor(t, rows, "env.dns_servers"); got.State != "changed" {
		t.Fatalf("env row %+v", got)
	}
	if got := rowFor(t, rows, "dns.addrs"); got.State != "changed" {
		t.Fatalf("dns row %+v", got)
	}
	ids := strings.Join(ruleIDs(findings), ",")
	if ids != "compare.dns_differs,compare.environment_differs" {
		t.Fatalf("findings %s", ids)
	}
	if !strings.Contains(findings[0].Explanation, "a different DNS server list, which") || findings[0].Severity != "warning" || findings[1].Severity != "info" {
		t.Fatalf("finding %+v", findings[0])
	}
}

func TestOldReportNotRecorded(t *testing.T) {
	base := run("https://a.test/", timings{observe.PhaseTotal: {10 * ms}})
	cand := withEnv(run("https://a.test/", timings{observe.PhaseTotal: {10 * ms}}), "10.0.0.2:53")
	rows, _, findings := Compare(base, cand)
	for _, row := range rows {
		if row.Area == "env" && (row.State != "not_recorded" || row.Baseline != nil) {
			t.Errorf("row %+v", row)
		}
	}
	if len(findings) != 0 {
		t.Fatalf("findings %v", ruleIDs(findings))
	}
}

func TestFailedSide(t *testing.T) {
	base := run("https://a.test/", timings{observe.PhaseTCPConnect: {5 * ms}, observe.PhaseTTFBWait: {50 * ms}, observe.PhaseTotal: {60 * ms}})
	cand := run("https://a.test/", timings{observe.PhaseTCPConnect: {5 * ms}})
	cand.Status = "failed"
	cand.Samples[0].Status = "failed"
	h := &cand.Samples[0].Hops[0]
	h.TLS, h.HTTP = nil, nil
	h.Error = &observe.ErrorInfo{Category: observe.ErrorConnectTimeout, Phase: observe.PhaseTCPConnect, Message: "timeout"}
	cand.Aggregates = map[observe.Phase]observe.Aggregate{}
	_, timing, findings := Compare(base, cand)
	if got := timingFor(t, timing, observe.PhaseTTFBWait); got.Confidence != "not_measured" || got.Notable || got.DeltaNS != nil {
		t.Fatalf("timing %+v", got)
	}
	if len(findings) == 0 || findings[0].RuleID != "compare.outcome_differs" || findings[0].Severity != "error" || !strings.Contains(findings[0].Summary, "tcp_connect") {
		t.Fatalf("findings %+v", findings)
	}
}

func TestIdenticalRuns(t *testing.T) {
	r := withEnv(run("https://a.test/", timings{observe.PhaseTotal: {10 * ms, 11 * ms}}), "10.0.0.2:53")
	rows, _, findings := Compare(r, r)
	for _, row := range rows {
		if row.State != "same" {
			t.Errorf("row %+v", row)
		}
	}
	if len(findings) != 0 {
		t.Fatalf("findings %v", ruleIDs(findings))
	}
}

func TestDifferentTargets(t *testing.T) {
	base := run("https://staging.a.test/", timings{observe.PhaseTotal: {10 * ms}})
	cand := run("https://prod.a.test/", timings{observe.PhaseTotal: {10 * ms}})
	cand.Samples[0].Hops[0].DNS.Addrs = []netip.Addr{netip.MustParseAddr("192.0.2.99")}
	cand.Samples[0].Hops[0].TLS.Chain[0].SHA256 = "bb"
	_, _, findings := Compare(base, cand)
	for _, f := range findings {
		if f.Severity != "info" {
			t.Errorf("%s is %s; differences expected between two hosts should be info", f.RuleID, f.Severity)
		}
	}
	if ids := strings.Join(ruleIDs(findings), ","); !strings.Contains(ids, "compare.target_differs") {
		t.Fatalf("findings %s", ids)
	}
}

func TestTLSVersionDiffers(t *testing.T) {
	base := run("https://a.test/", timings{observe.PhaseTotal: {10 * ms}})
	cand := run("https://a.test/", timings{observe.PhaseTotal: {10 * ms}})
	cand.Samples[0].Hops[0].TLS.Version = "1.2"
	cand.Samples[0].Hops[0].HTTP.Status = 503
	_, _, findings := Compare(base, cand)
	if ids := strings.Join(ruleIDs(findings), ","); ids != "compare.http_differs,compare.tls_differs" {
		t.Fatalf("findings %s", ids)
	}
	for i, f := range findings {
		if f.ID != []string{"fnd_1", "fnd_2"}[i] || len(f.Evidence) == 0 {
			t.Errorf("finding %+v", f)
		}
	}
}
