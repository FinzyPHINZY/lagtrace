package diagnose

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func tlsReport(notAfter time.Duration) *observe.TLSReport {
	started := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	days := int(notAfter / (24 * time.Hour))
	return &observe.TLSReport{
		Target: "api.example.test:443", Status: "ok", StartedAt: started,
		TLS: &observe.TLSInfo{Version: "1.3", ServerName: "api.example.test", Verified: true, DaysRemaining: &days, Chain: []observe.CertSummary{{Subject: "CN=api.example.test", SANs: []string{"api.example.test"}, NotAfter: started.Add(notAfter)}}},
		Phases: map[observe.Phase]*observe.Observation{
			observe.PhaseDNS:        observe.Measured("obs_1", observe.PhaseDNS, 0, 4_000_000),
			observe.PhaseTCPConnect: observe.Measured("obs_2", observe.PhaseTCPConnect, 4_000_000, 28_000_000),
			observe.PhaseTLS:        observe.Measured("obs_3", observe.PhaseTLS, 28_000_000, 66_000_000),
			observe.PhaseTotal:      observe.Measured("obs_4", observe.PhaseTotal, 0, 66_000_000),
		},
		ClientCertificate: observe.ClientCertificate{Outcome: "not_requested"},
	}
}

func ruleIDs(findings []observe.Finding) []string {
	ids := []string{}
	for _, f := range findings {
		ids = append(ids, f.RuleID+":"+f.Severity)
	}
	return ids
}

func TestEvaluateTLSRules(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name   string
		expiry time.Duration
		change func(*observe.TLSReport)
		want   []string
	}{
		{"healthy", 90 * day, func(*observe.TLSReport) {}, []string{}},
		{"expiring", 12 * day, func(*observe.TLSReport) {}, []string{"tls.expiring:warning"}},
		{"expiring soon", 2 * day, func(*observe.TLSReport) {}, []string{"tls.expiring:error"}},
		{"expired", -3 * day, func(r *observe.TLSReport) {
			r.Status, r.TLS.Verified = "failed", false
			r.TLS.VerifyError = &observe.VerifyError{Category: "expired"}
			r.Error = &observe.ErrorInfo{Category: observe.ErrorTLSVerify, Phase: observe.PhaseTLS}
		}, []string{"tls.verify_failed:error"}},
		{"expired insecure", -3 * day, func(r *observe.TLSReport) {
			r.Insecure, r.TLS.Verified = true, false
			r.TLS.VerifyError = &observe.VerifyError{Category: "expired"}
		}, []string{"tls.expiring:error", "tls.insecure:warning"}},
		{"refused", 90 * day, func(r *observe.TLSReport) {
			r.Status, r.TLS = "failed", nil
			r.Phases[observe.PhaseTLS] = observe.Unavailable("obs_3", observe.PhaseTLS, "not_reached")
			r.Error = &observe.ErrorInfo{Category: observe.ErrorConnectRefused, Phase: observe.PhaseTCPConnect}
		}, []string{"conn.failed:error"}},
		{"nxdomain", 90 * day, func(r *observe.TLSReport) {
			r.Status, r.TLS = "failed", nil
			r.Error = &observe.ErrorInfo{Category: observe.ErrorDNSNXDomain, Phase: observe.PhaseDNS}
		}, []string{"dns.failed:error"}},
		{"client cert requested", 90 * day, func(r *observe.TLSReport) {
			r.ClientCertificate = observe.ClientCertificate{Requested: true, Outcome: "no_rejection_seen"}
		}, []string{"tls.client_cert_requested:info"}},
		{"client cert rejected", 90 * day, func(r *observe.TLSReport) {
			r.Status = "failed"
			r.ClientCertificate = observe.ClientCertificate{Requested: true, Outcome: "rejected"}
		}, []string{"tls.client_cert_requested:error"}},
		{"closed", 90 * day, func(r *observe.TLSReport) {
			r.Status = "failed"
			r.ClientCertificate = observe.ClientCertificate{Requested: true, Provided: true, Outcome: "connection_closed"}
		}, []string{"tls.client_cert_requested:error"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := tlsReport(tc.expiry)
			tc.change(report)
			findings := EvaluateTLS(report)
			if got := ruleIDs(findings); !slices.Equal(got, tc.want) {
				t.Fatalf("rules = %v, want %v", got, tc.want)
			}
			for i, f := range findings {
				if f.ID == "" || f.RuleVersion < 1 || f.Explanation == "" || len(f.Evidence) == 0 || len(f.Limitations) == 0 || len(f.Next) == 0 {
					t.Errorf("incomplete finding %d: %#v", i, f)
				}
				for _, next := range f.Next {
					if strings.HasPrefix(next, "lagtrace tls") && strings.Contains(next, "--samples") {
						t.Errorf("next command is not runnable: %q", next)
					}
				}
				if strings.Contains(f.Summary, "-3") || strings.Contains(f.Summary, "in 0 days") {
					t.Errorf("summary = %q", f.Summary)
				}
			}
		})
	}
}

func TestEvaluateTLSWording(t *testing.T) {
	expired := tlsReport(-time.Hour)
	expired.Insecure = true
	if got := EvaluateTLS(expired)[0].Summary; got != "The certificate has expired" {
		t.Errorf("expired summary = %q", got)
	}
	closed := tlsReport(90 * 24 * time.Hour)
	closed.ClientCertificate = observe.ClientCertificate{Requested: true, Outcome: "connection_closed"}
	if f := EvaluateTLS(closed)[0]; f.Confidence != "medium" || strings.Contains(f.Summary, "rejected") {
		t.Errorf("closed finding = %#v", f)
	}
}
