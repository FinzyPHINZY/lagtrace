package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func testTLSReport() *observe.TLSReport {
	started := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	days := 12
	return &observe.TLSReport{
		SchemaVersion: "1", Kind: "tls", Tool: observe.ToolInfo{Name: "lagtrace", Version: "test", Commit: "abc", Go: "go1.23"},
		ID: "run_1", StartedAt: started, DurationNS: 66_000_000, Target: "api.example.test:443", Status: "ok",
		Vantage:         observe.Vantage{OS: "linux", Arch: "amd64"},
		DNS:             &observe.DNSResult{Path: "system", Server: "system", Queries: []observe.DNSQuery{}, CNAMEChain: []string{}, Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.7")}},
		ConnectAttempts: []observe.ConnectAttempt{{ID: "conn_1", Address: netip.MustParseAddrPort("203.0.113.7:443"), Family: "ipv4", StartNS: 4_000_000, EndNS: 28_000_000, Outcome: observe.ConnectConnected}},
		TLS: &observe.TLSInfo{Version: "1.3", Cipher: "TLS_AES_128_GCM_SHA256", ALPN: "h2", ServerName: "api.example.test", Verified: true, DaysRemaining: &days, Revocation: "unknown", Chain: []observe.CertSummary{
			{Subject: "CN=api.example.test", Issuer: "CN=Example CA R3,O=Example\\, Inc.,C=US", SANs: []string{"api.example.test", "www.example.test"}, NotBefore: started.AddDate(0, -2, 0), NotAfter: started.Add(12*24*time.Hour + time.Hour), SHA256: "aa11"},
			{Subject: "CN=Example CA R3,O=Example\\, Inc.,C=US", Issuer: "CN=Example Root", SANs: []string{}, NotBefore: started.AddDate(-1, 0, 0), NotAfter: started.Add(410*24*time.Hour + time.Hour), SHA256: "bb22"},
		}},
		ClientCertificate: observe.ClientCertificate{Outcome: "not_requested"},
		Phases: map[observe.Phase]*observe.Observation{
			observe.PhaseDNS:        observe.Measured("obs_1", observe.PhaseDNS, 0, 4_000_000),
			observe.PhaseTCPConnect: observe.Measured("obs_2", observe.PhaseTCPConnect, 4_000_000, 28_000_000),
			observe.PhaseTLS:        observe.Measured("obs_3", observe.PhaseTLS, 28_000_000, 66_000_000),
			observe.PhaseTotal:      observe.Measured("obs_4", observe.PhaseTotal, 0, 66_000_000),
		},
		Notes:    []string{},
		Findings: []observe.Finding{{ID: "fnd_1", RuleID: "tls.expiring", RuleVersion: 1, Severity: "warning", Confidence: "high", Summary: "TLS certificate expires in 12 days", Explanation: "The certificate ends soon.", Evidence: []string{"obs_3"}, Limitations: []string{"One connection only."}, Next: []string{"lagtrace diagnose https://api.example.test:443/ --samples 5"}}},
	}
}

func untrustedTLSReport() *observe.TLSReport {
	r := testTLSReport()
	r.Status = "failed"
	r.TLS.Verified = false
	r.TLS.VerifyError = &observe.VerifyError{Category: "hostname_mismatch", Detail: "x509: certificate is valid for www.example.test, not api.example.test"}
	r.Error = &observe.ErrorInfo{Category: observe.ErrorTLSVerify, Phase: observe.PhaseTLS, Message: "x509: certificate is valid for www.example.test, not api.example.test"}
	r.Findings = []observe.Finding{}
	return r
}

func refusedTLSReport() *observe.TLSReport {
	r := testTLSReport()
	r.Status, r.TLS = "failed", nil
	r.ClientCertificate.Outcome = "unknown"
	r.ConnectAttempts[0].Outcome = observe.ConnectRefused
	r.Phases[observe.PhaseTLS] = observe.Unavailable("obs_3", observe.PhaseTLS, "not_reached")
	r.Error = &observe.ErrorInfo{Category: observe.ErrorConnectRefused, Phase: observe.PhaseTCPConnect, Message: "connection refused"}
	r.Notes = []string{"A proxy is configured for this host, but this command connects directly."}
	r.Findings = []observe.Finding{}
	return r
}

func rejectedTLSReport() *observe.TLSReport {
	r := testTLSReport()
	r.Status = "failed"
	r.ClientCertificate = observe.ClientCertificate{Requested: true, Outcome: "rejected"}
	r.Error = &observe.ErrorInfo{Category: observe.ErrorTLSHandshake, Phase: observe.PhaseTLS, Message: "remote error: tls: certificate required"}
	r.Findings = []observe.Finding{}
	return r
}

func renderTLS(t *testing.T, r *observe.TLSReport, style string, width int) string {
	t.Helper()
	var b bytes.Buffer
	var err error
	switch style {
	case "styled":
		err = WriteTLSStyled(&b, r, nil, StyledOptions{Color: true, Width: width})
	case "verbose":
		err = WriteTLSHuman(&b, r, nil, HumanOptions{Verbose: true, Width: width})
	case "quiet":
		err = WriteTLSHuman(&b, r, nil, HumanOptions{Quiet: true, Width: width})
	default:
		err = WriteTLSHuman(&b, r, nil, HumanOptions{Width: width})
	}
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestTLSGoldens(t *testing.T) {
	for name, tc := range map[string]struct {
		report *observe.TLSReport
		style  string
	}{
		"trusted.human": {testTLSReport(), "human"}, "trusted.styled": {testTLSReport(), "styled"}, "verbose.human": {testTLSReport(), "verbose"}, "quiet.human": {testTLSReport(), "quiet"},
		"untrusted.human": {untrustedTLSReport(), "human"}, "untrusted.styled": {untrustedTLSReport(), "styled"},
		"refused.human": {refusedTLSReport(), "human"}, "rejected.human": {rejectedTLSReport(), "human"},
	} {
		t.Run(name, func(t *testing.T) {
			got := renderTLS(t, tc.report, tc.style, 90)
			path := filepath.Join("testdata", "tls_"+name+".golden")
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

func TestTLSHumanContent(t *testing.T) {
	insecure := untrustedTLSReport()
	insecure.Status, insecure.Insecure, insecure.Error = "ok", true, nil
	requested := testTLSReport()
	requested.ClientCertificate = observe.ClientCertificate{Requested: true, Outcome: "no_rejection_seen"}
	noName := testTLSReport()
	noName.TLS.Chain[0].Subject = ""
	expired := untrustedTLSReport()
	expired.TLS.VerifyError.Category = "expired"
	expired.TLS.Chain[0].NotAfter = expired.StartedAt.Add(-25 * time.Hour)
	for _, tc := range []struct {
		name   string
		report *observe.TLSReport
		want   []string
		not    string
	}{
		{"trusted", testTLSReport(), []string{"api.example.test:443 → trusted · TLS 1.3 · h2 · 203.0.113.7 (IPv4)", "expires in 12 days (2026-12-30)", "issued by Example CA R3", "expires in 410 days", "issued by Example Root", "not sent by the server", "not checked"}, "\x1b"},
		{"untrusted", untrustedTLSReport(), []string{"not trusted (hostname mismatch)", "Example CA R3", "valid for www.example.test"}, "→ trusted"},
		{"insecure", insecure, []string{"not trusted (hostname mismatch)", "!! TLS verification disabled (--insecure)", "Problem     x509: certificate is valid for www.example.test"}, "→ trusted"},
		{"refused", refusedTLSReport(), []string{"failed (TCP connect)", "connection refused", "Note: A proxy is configured"}, "Certificate"},
		{"rejected", rejectedTLSReport(), []string{"failed (client certificate required)", "certificate required"}, "→ trusted"},
		{"requested", requested, []string{"requested; no rejection seen"}, "accepted"},
		{"no common name", noName, []string{"api.example.test "}, "(unnamed)"},
		{"expired", expired, []string{"expired 1 day ago"}, "expires in -"},
	} {
		got := renderTLS(t, tc.report, "human", 90)
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in\n%s", tc.name, want, got)
			}
		}
		if strings.Contains(got, tc.not) {
			t.Errorf("%s: unexpected %q in\n%s", tc.name, tc.not, got)
		}
	}
}

func TestTLSManyNamesAndHostileText(t *testing.T) {
	r := testTLSReport()
	r.TLS.Chain[0].SANs = nil
	for i := 0; i < 300; i++ {
		r.TLS.Chain[0].SANs = append(r.TLS.Chain[0].SANs, fmt.Sprintf("host-%03d.example.test", i))
	}
	r.TLS.Chain[0].Subject = "CN=" + strings.Repeat("long", 60)
	for _, width := range []int{40, 60, 90, 200} {
		for _, line := range strings.Split(renderTLS(t, r, "styled", width), "\n") {
			if strings.Contains(line, "host-") && lipgloss.Width(line) > width {
				t.Errorf("width %d: line is %d wide: %q", width, lipgloss.Width(line), line)
			}
		}
	}
	if got := renderTLS(t, r, "human", 90); !strings.Contains(got, " more") || strings.Contains(got, "host-299") {
		t.Errorf("names are not shortened:\n%s", got)
	}
	if got := renderTLS(t, r, "verbose", 90); !strings.Contains(got, "host-299") {
		t.Error("--verbose does not list every name")
	}
	hostile := testTLSReport()
	hostile.TLS.Chain[0].Subject, hostile.TLS.Chain[0].Issuer, hostile.TLS.Chain[0].SANs = "CN=evil\x1b[2J", "CN=bad\x1b]0;x\a", []string{"a\x1b[31mb"}
	hostile.TLS.ALPN, hostile.Error = "h2\x1b[1m", &observe.ErrorInfo{Category: observe.ErrorTLSHandshake, Phase: observe.PhaseTLS, Message: "x\x1b[2J"}
	for _, style := range []string{"human", "verbose"} {
		if got := renderTLS(t, hostile, style, 90); strings.ContainsAny(got, "\x1b\a") {
			t.Errorf("%s output contains control bytes: %q", style, got)
		}
	}
	if got := renderTLS(t, hostile, "styled", 90); strings.Contains(got, "\x1b[2J") || strings.Contains(got, "\x1b]0") {
		t.Errorf("styled output passes hostile sequences: %q", got)
	}
}

func TestTLSJSONValidatesAgainstSchema(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "api", "schema", "tls-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(contents, &doc); err != nil {
		t.Fatal(err)
	}
	const id = "https://github.com/FinzyPHINZY/lagtrace/api/schema/tls-v1.json"
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*observe.TLSReport{"trusted": testTLSReport(), "untrusted": untrustedTLSReport(), "refused": refusedTLSReport(), "rejected": rejectedTLSReport()} {
		var b bytes.Buffer
		if err := WriteTLSJSON(&b, r, nil); err != nil {
			t.Fatal(err)
		}
		var output map[string]any
		if err := json.Unmarshal(b.Bytes(), &output); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(output); err != nil {
			t.Errorf("%s: %v\n%s", name, err, b.String())
		}
		if output["kind"] != "tls" || output["schema_version"] != "1" {
			t.Errorf("%s: kind %v version %v", name, output["kind"], output["schema_version"])
		}
	}
}

func TestTLSLongIssuerNames(t *testing.T) {
	r := testTLSReport()
	long := "Example Public Server Authentication Root Certification Authority E46"
	r.TLS.Chain[1].Subject = "CN=" + long
	if got := renderTLS(t, r, "human", 0); !strings.Contains(got, long) {
		t.Errorf("piped output shortens the issuer:\n%s", got)
	}
	if got := renderTLS(t, r, "styled", 80); strings.Contains(got, long) || !strings.Contains(got, "…") {
		t.Errorf("terminal output does not shorten the issuer:\n%s", got)
	}
}
