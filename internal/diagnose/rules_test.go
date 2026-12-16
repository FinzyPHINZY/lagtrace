package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestTimingRules(t *testing.T) {
	t.Run("ttfb dominant", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: 12 * time.Millisecond, observe.PhaseTCPConnect: 24 * time.Millisecond, observe.PhaseTLS: 38 * time.Millisecond, observe.PhaseRequestWrite: 2 * time.Millisecond, observe.PhaseTTFBWait: 1240 * time.Millisecond, observe.PhaseBodyDownload: 16 * time.Millisecond})
		f := mustFinding(t, run, "ttfb.dominant")
		if f.Severity != "warning" || f.Confidence != "high" || f.Summary != "Waiting for first byte dominates (93% of total)" {
			t.Fatalf("finding=%#v", f)
		}
		if !contains(f.Evidence, "obs_ttfb_wait") || f.Limitations[0] != "Client-side timing cannot tell application, database or upstream proxy apart." || f.Next[0] != "lagtrace diagnose <target> --samples 5" {
			t.Fatalf("finding=%#v", f)
		}
		if got := Evaluate(run, "<target>"); len(got) != 1 {
			t.Fatalf("findings=%#v", got)
		}
	})
	t.Run("ttfb negative below minimum", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: 150 * time.Millisecond, observe.PhaseBodyDownload: 50 * time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "ttfb.dominant") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("ttfb persists warm", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: time.Second})
		for i, d := range []time.Duration{950 * time.Millisecond, 1010 * time.Millisecond} {
			h := run.Samples[0].Hops[0]
			h.ID = "hop_warm_" + string(rune('1'+i))
			h.Phases = map[observe.Phase]*observe.Observation{observe.PhaseTTFBWait: observe.Measured("obs_warm_"+string(rune('1'+i)), observe.PhaseTTFBWait, 0, int64(d))}
			run.Samples = append(run.Samples, observe.Sample{Status: "ok", Hops: []observe.Hop{h}})
		}
		if !hasFinding(Evaluate(run, "target"), "ttfb.persists_warm") {
			t.Fatal("missing warm-persistence finding")
		}
	})
	t.Run("ttfb no persistence", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: time.Second})
		h := run.Samples[0].Hops[0]
		for i, d := range []time.Duration{300 * time.Millisecond, 310 * time.Millisecond} {
			warm := h
			warm.Phases = map[observe.Phase]*observe.Observation{observe.PhaseTTFBWait: observe.Measured("obs_cold_"+string(rune('1'+i)), observe.PhaseTTFBWait, 0, int64(d))}
			run.Samples = append(run.Samples, observe.Sample{Status: "ok", Hops: []observe.Hop{warm}})
		}
		if hasFinding(Evaluate(run, "target"), "ttfb.persists_warm") {
			t.Fatal("unexpected warm-persistence finding")
		}
	})
	t.Run("one sample cannot persist", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: time.Second})
		if hasFinding(Evaluate(run, "target"), "ttfb.persists_warm") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("setup dominant", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: 120 * time.Millisecond, observe.PhaseTCPConnect: 100 * time.Millisecond, observe.PhaseTLS: 100 * time.Millisecond, observe.PhaseTTFBWait: 100 * time.Millisecond})
		if !hasFinding(Evaluate(run, "target"), "setup.dominant") {
			t.Fatal("missing finding")
		}
	})
	t.Run("setup negative", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: 50 * time.Millisecond, observe.PhaseTCPConnect: 20 * time.Millisecond, observe.PhaseTLS: 20 * time.Millisecond, observe.PhaseTTFBWait: 200 * time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "setup.dominant") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("dns slow", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: 200 * time.Millisecond})
		if !hasFinding(Evaluate(run, "target"), "dns.slow") {
			t.Fatal("missing finding")
		}
	})
	t.Run("dns fast", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: 199 * time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "dns.slow") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("tls slow versus rtt", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: 20 * time.Millisecond, observe.PhaseTLS: 100 * time.Millisecond})
		if !hasFinding(Evaluate(run, "target"), "tls.slow_vs_rtt") {
			t.Fatal("missing finding")
		}
	})
	t.Run("tls not slow versus rtt", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: 20 * time.Millisecond, observe.PhaseTLS: 80 * time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "tls.slow_vs_rtt") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("body dominant", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: 100 * time.Millisecond, observe.PhaseBodyDownload: 200 * time.Millisecond})
		run.Samples[0].Hops[0].HTTP = &observe.HTTPInfo{ResponseBytes: 2048}
		if !hasFinding(Evaluate(run, "target"), "body.dominant") {
			t.Fatal("missing finding")
		}
	})
	t.Run("body not dominant", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: 200 * time.Millisecond, observe.PhaseBodyDownload: 100 * time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "body.dominant") {
			t.Fatal("unexpected finding")
		}
	})
}

func TestProtocolRules(t *testing.T) {
	t.Run("body truncated", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseBodyDownload: time.Millisecond})
		run.Samples[0].Hops[0].HTTP = &observe.HTTPInfo{Truncated: true}
		if !hasFinding(Evaluate(run, "target"), "body.truncated") {
			t.Fatal("missing finding")
		}
	})
	t.Run("body complete", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseBodyDownload: time.Millisecond})
		run.Samples[0].Hops[0].HTTP = &observe.HTTPInfo{}
		if hasFinding(Evaluate(run, "target"), "body.truncated") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("family fallback", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: 300 * time.Millisecond})
		h := &run.Samples[0].Hops[0]
		h.ConnectAttempts = []observe.ConnectAttempt{{Family: "ipv6", Outcome: observe.ConnectUnreachable, StartNS: 0, EndNS: 10}, {Family: "ipv4", Outcome: observe.ConnectConnected, StartNS: 250_000_000, EndNS: 270_000_000}}
		f := mustFinding(t, run, "ip.family_fallback")
		if f.Summary != "IPv6 connection failed; IPv4 fallback cost 250 ms" {
			t.Fatalf("summary=%q", f.Summary)
		}
	})
	t.Run("family no fallback", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: 10 * time.Millisecond})
		run.Samples[0].Hops[0].ConnectAttempts = []observe.ConnectAttempt{{Family: "ipv4", Outcome: observe.ConnectConnected}}
		if hasFinding(Evaluate(run, "target"), "ip.family_fallback") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("address failed", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: 20 * time.Millisecond})
		run.Samples[0].Hops[0].ConnectAttempts = []observe.ConnectAttempt{{Family: "ipv6", Outcome: observe.ConnectRefused}, {Family: "ipv4", Outcome: observe.ConnectConnected}}
		if !hasFinding(Evaluate(run, "target"), "ip.address_failed") {
			t.Fatal("missing finding")
		}
	})
	t.Run("address all connected", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: 20 * time.Millisecond})
		run.Samples[0].Hops[0].ConnectAttempts = []observe.ConnectAttempt{{Family: "ipv4", Outcome: observe.ConnectConnected}}
		if hasFinding(Evaluate(run, "target"), "ip.address_failed") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("redirect overhead", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTotal: time.Second})
		h := run.Samples[0].Hops[0]
		h.HTTP = &observe.HTTPInfo{Status: 302}
		next := h
		next.ID = "hop_2"
		p := h.ID
		next.RedirectParent = &p
		next.Phases = map[observe.Phase]*observe.Observation{observe.PhaseTotal: observe.Measured("obs_redirect_total", observe.PhaseTotal, 0, 300_000_000)}
		run.Samples[0].Hops = append(run.Samples[0].Hops, next)
		if !hasFinding(Evaluate(run, "target"), "redirect.overhead") {
			t.Fatal("missing finding")
		}
	})
	t.Run("redirect small", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTotal: time.Second})
		if hasFinding(Evaluate(run, "target"), "redirect.overhead") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("http status", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: time.Millisecond})
		run.Samples[0].Hops[0].HTTP = &observe.HTTPInfo{Status: 503}
		f := mustFinding(t, run, "http.status")
		if f.Severity != "info" {
			t.Fatalf("finding=%#v", f)
		}
	})
	t.Run("http status expected mismatch is still info", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: time.Millisecond})
		run.Samples[0].Hops[0].HTTP = &observe.HTTPInfo{Status: 503}
		matched := false
		run.Samples[0].ExpectStatusMatched = &matched
		if !hasFinding(Evaluate(run, "target"), "http.status") {
			t.Fatal("missing informational status finding")
		}
	})
	t.Run("successful status", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: time.Millisecond})
		run.Samples[0].Hops[0].HTTP = &observe.HTTPInfo{Status: 200}
		if hasFinding(Evaluate(run, "target"), "http.status") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("proxy path", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: time.Millisecond})
		run.Samples[0].Hops[0].Proxy = &observe.ProxyInfo{URL: "http://proxy.test"}
		if !hasFinding(Evaluate(run, "target"), "proxy.in_path") {
			t.Fatal("missing finding")
		}
	})
	t.Run("no proxy", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "proxy.in_path") {
			t.Fatal("unexpected finding")
		}
	})
}

func TestTLSRules(t *testing.T) {
	t.Run("expiring warning", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		days := 10
		run.Samples[0].Hops[0].TLS = &observe.TLSInfo{DaysRemaining: &days}
		if f := mustFinding(t, run, "tls.expiring"); f.Severity != "warning" {
			t.Fatalf("finding=%#v", f)
		}
	})
	t.Run("expiring error", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		days := 2
		run.Samples[0].Hops[0].TLS = &observe.TLSInfo{DaysRemaining: &days}
		if f := mustFinding(t, run, "tls.expiring"); f.Severity != "error" {
			t.Fatalf("finding=%#v", f)
		}
	})
	t.Run("not expiring", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		days := 30
		run.Samples[0].Hops[0].TLS = &observe.TLSInfo{DaysRemaining: &days}
		if hasFinding(Evaluate(run, "target"), "tls.expiring") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("verify failed", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		run.Samples[0].Hops[0].TLS = &observe.TLSInfo{ServerName: "api.test", VerifyError: &observe.VerifyError{Category: "hostname_mismatch"}, Chain: []observe.CertSummary{{SANs: []string{"other.test"}}}}
		f := mustFinding(t, run, "tls.verify_failed")
		if f.Severity != "error" || !strings.Contains(f.Summary, "api.test") || !strings.Contains(f.Summary, "other.test") {
			t.Fatalf("finding=%#v", f)
		}
	})
	t.Run("verify okay", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		run.Samples[0].Hops[0].TLS = &observe.TLSInfo{Verified: true}
		if hasFinding(Evaluate(run, "target"), "tls.verify_failed") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("insecure", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		run.Insecure = true
		run.Samples[0].Hops[0].TLS = &observe.TLSInfo{Insecure: true, VerifyError: &observe.VerifyError{Category: "unknown_authority"}}
		if !hasFinding(Evaluate(run, "target"), "tls.insecure") {
			t.Fatal("missing finding")
		}
		if hasFinding(Evaluate(run, "target"), "tls.verify_failed") {
			t.Fatal("verification was disabled, so it cannot fail")
		}
	})
	t.Run("secure", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTLS: time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "tls.insecure") {
			t.Fatal("unexpected finding")
		}
	})
}

func TestFailureRules(t *testing.T) {
	t.Run("connection failed", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: time.Millisecond})
		run.Samples[0].Hops[0].Error = &observe.ErrorInfo{Category: observe.ErrorConnectRefused}
		if !hasFinding(Evaluate(run, "target"), "conn.failed") {
			t.Fatal("missing finding")
		}
	})
	t.Run("connection success", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseTCPConnect: time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "conn.failed") {
			t.Fatal("unexpected finding")
		}
	})
	t.Run("dns failed", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: time.Millisecond})
		run.Samples[0].Hops[0].Error = &observe.ErrorInfo{Category: observe.ErrorDNSNXDomain}
		if !hasFinding(Evaluate(run, "target"), "dns.failed") {
			t.Fatal("missing finding")
		}
	})
	t.Run("dns success", func(t *testing.T) {
		run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: time.Millisecond})
		if hasFinding(Evaluate(run, "target"), "dns.failed") {
			t.Fatal("unexpected finding")
		}
	})
}

func TestRuleQualityAndEvidence(t *testing.T) {
	run := runWith(map[observe.Phase]time.Duration{observe.PhaseDNS: 250 * time.Millisecond, observe.PhaseTCPConnect: 20 * time.Millisecond, observe.PhaseTLS: 150 * time.Millisecond, observe.PhaseTTFBWait: 400 * time.Millisecond, observe.PhaseBodyDownload: 500 * time.Millisecond})
	h := &run.Samples[0].Hops[0]
	h.HTTP = &observe.HTTPInfo{Status: 503, Truncated: true, ResponseBytes: 1000}
	h.TLS = &observe.TLSInfo{ServerName: "api.test", Insecure: true, VerifyError: &observe.VerifyError{Category: "hostname_mismatch"}, Chain: []observe.CertSummary{{SANs: []string{"other.test"}}}}
	h.ConnectAttempts = []observe.ConnectAttempt{{Family: "ipv6", Outcome: observe.ConnectUnreachable}, {Family: "ipv4", Outcome: observe.ConnectConnected}}
	h.Proxy = &observe.ProxyInfo{URL: "http://proxy.test"}
	findings := Evaluate(run, "<target>")
	if len(findings) < 5 {
		t.Fatalf("findings=%#v", findings)
	}
	ids := map[string]bool{}
	for _, sample := range run.Samples {
		for _, hop := range sample.Hops {
			for _, o := range hop.Phases {
				if o != nil {
					ids[o.ID] = true
				}
			}
		}
	}
	banned := []string{"database", "garbage collect", "gc", "cache miss", "your server is"}
	for _, finding := range findings {
		if len(finding.Evidence) == 0 {
			t.Errorf("finding %s has no evidence", finding.RuleID)
		}
		for _, id := range finding.Evidence {
			if !ids[id] {
				t.Errorf("finding %s cites missing observation %s", finding.RuleID, id)
			}
		}
		text := strings.ToLower(finding.Summary + " " + finding.Explanation)
		for _, word := range banned {
			if strings.Contains(text, word) {
				t.Errorf("finding %s uses unsupported cause %q", finding.RuleID, word)
			}
		}
	}
	for i := 1; i < len(findings); i++ {
		previous, current := findings[i-1], findings[i]
		if severityRank(previous.Severity) > severityRank(current.Severity) || (previous.Severity == current.Severity && previous.RuleID > current.RuleID) {
			t.Fatalf("findings are out of order: %s then %s", previous.RuleID, current.RuleID)
		}
		if findings[i-1].ID >= findings[i].ID {
			t.Fatalf("finding IDs are not deterministic sequence: %q then %q", findings[i-1].ID, findings[i].ID)
		}
	}
	if again := Evaluate(run, "<target>"); !sameFindings(findings, again) {
		t.Fatalf("evaluation order is not deterministic: %v / %v", findings, again)
	}
}

func TestNextCommandsRedactTarget(t *testing.T) {
	run := runWith(map[observe.Phase]time.Duration{observe.PhaseTTFBWait: 300 * time.Millisecond, observe.PhaseBodyDownload: 10 * time.Millisecond})
	findings := Evaluate(run, "https://user:password@example.test/path?token=secret")
	if len(findings) == 0 {
		t.Fatal("expected a timing finding")
	}
	for _, finding := range findings {
		for _, command := range finding.Next {
			if strings.Contains(command, "password") || strings.Contains(command, "secret") {
				t.Errorf("unredacted command %q", command)
			}
		}
	}
}

func mustFinding(t *testing.T, run *observe.Run, id string) observe.Finding {
	t.Helper()
	for _, f := range Evaluate(run, "<target>") {
		if f.RuleID == id {
			return f
		}
	}
	t.Fatalf("missing rule %s", id)
	return observe.Finding{}
}
func hasFinding(findings []observe.Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}
func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
func sameFindings(a, b []observe.Finding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].RuleID != b[i].RuleID {
			return false
		}
	}
	return true
}

func runWith(phases map[observe.Phase]time.Duration) *observe.Run {
	ids := &observe.IDGen{}
	phaseMap := map[observe.Phase]*observe.Observation{}
	var offset, total int64
	for _, phase := range observe.PhaseOrder {
		duration, ok := phases[phase]
		if !ok {
			phaseMap[phase] = observe.Unavailable(ids.Next("obs"), phase, "not_measured")
			continue
		}
		start := offset
		d := int64(duration)
		phaseMap[phase] = observe.Measured("obs_"+string(phase), phase, start, start+d)
		offset += d
		total += d
	}
	if duration, ok := phases[observe.PhaseTotal]; ok {
		total = int64(duration)
	}
	phaseMap[observe.PhaseTotal] = observe.Measured("obs_total", observe.PhaseTotal, 0, total)
	hop := observe.Hop{ID: "hop_1", Phases: phaseMap, ConnectAttempts: []observe.ConnectAttempt{}}
	return &observe.Run{Status: "ok", DurationNS: total, Target: "target", Samples: []observe.Sample{{Index: 1, Status: "ok", Hops: []observe.Hop{hop}}}}
}
