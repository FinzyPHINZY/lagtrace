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

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestJSONValidatesAgainstSchema(t *testing.T) {
	compiler := jsonschema.NewCompiler()
	schemaPath := filepath.Join("..", "..", "api", "schema", "v1.json")
	contents, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var schemaDoc any
	if err = json.Unmarshal(contents, &schemaDoc); err != nil {
		t.Fatal(err)
	}
	const schemaURL = "https://github.com/FinzyPHINZY/lagtrace/api/schema/v1.json"
	if err = compiler.AddResource(schemaURL, schemaDoc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(schemaURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"success", "tls failure", "redirect chain", "multi sample", "interrupted", "environment", "environment without routes"} {
		t.Run(name, func(t *testing.T) {
			run := testRun()
			switch name {
			case "tls failure":
				run.Status = "failed"
				run.Samples[0].Status = "failed"
				hop := &run.Samples[0].Hops[0]
				hop.Error = &observe.ErrorInfo{Category: observe.ErrorTLSVerify, Phase: observe.PhaseTLS, Message: "hostname mismatch"}
				hop.TLS.VerifyError = &observe.VerifyError{Category: "hostname_mismatch", Detail: "wrong host"}
			case "redirect chain":
				hop := run.Samples[0].Hops[0]
				hop.HTTP.Status = 302
				hop.HTTP.Location = "/next"
				next := hop
				next.ID = "hop_2"
				parent := hop.ID
				next.RedirectParent = &parent
				next.HTTP.Status = 200
				run.Samples[0].Hops = append(run.Samples[0].Hops, next)
			case "multi sample":
				sample := run.Samples[0]
				sample.Index = 2
				run.Samples = append(run.Samples, sample)
				run.Aggregates[observe.PhaseTTFBWait] = observe.Aggregate{Count: 2, MinNS: i64(1), MedianNS: i64(2), MaxNS: i64(3)}
			case "environment":
				run.Environment = testEnvironment()
			case "environment without routes":
				run.Environment = &observe.Environment{DNSSearch: []string{}, ProxyEnv: []observe.ProxyVar{}, CASource: "system", DNSServersUnavailableReason: "cannot read DNS configuration"}
			case "interrupted":
				run.Status = "interrupted"
				run.Samples[0].Status = "failed"
				run.Samples[0].Hops[0].Error = &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: observe.PhaseTTFBWait, Message: "cancelled"}
			}
			var output bytes.Buffer
			if err := WriteJSON(&output, run, security.NewRedactor(nil, nil)); err != nil {
				t.Fatal(err)
			}
			var doc any
			if err := json.Unmarshal(output.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(doc); err != nil {
				t.Fatalf("schema validation: %v\n%s", err, output.String())
			}
		})
	}
}

func TestJSONGolden(t *testing.T) {
	var output bytes.Buffer
	if err := WriteJSON(&output, testRun(), security.NewRedactor(nil, nil)); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "success.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.Bytes(), want) {
		t.Fatalf("JSON differs from golden\n--- got ---\n%s\n--- want ---\n%s", output.String(), want)
	}
}

func TestJSONNullsNotZero(t *testing.T) {
	run := testRun()
	run.Samples[0].Hops[0].Phases[observe.PhaseDNS] = observe.Unavailable("obs_dns", observe.PhaseDNS, "ip_literal")
	var output bytes.Buffer
	if err := WriteJSON(&output, run, security.NewRedactor(nil, nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"duration_ns": null`) || strings.Contains(output.String(), `"duration_ns": 0`) {
		t.Fatalf("unavailable phase encoded as zero:\n%s", output.String())
	}
}

func TestJSONIncludesMethod(t *testing.T) {
	run := testRun()
	run.Method = "HEAD"
	var output bytes.Buffer
	if err := WriteJSON(&output, run, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"method": "HEAD"`) {
		t.Fatal(output.String())
	}
}

func TestJSONRedacts(t *testing.T) {
	run := testRun()
	run.Target = "https://user:password@example.test/?token=token-canary"
	run.Samples[0].Hops[0].URL = run.Target
	run.Samples[0].Hops[0].HTTP.Headers["Authorization"] = "Bearer auth-canary"
	run.Samples[0].Hops[0].Error = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseTTFBWait, Message: `request https://user:password@example.test/?token=token-canary: Bearer auth-canary`}
	redactor := security.NewRedactor(nil, []string{"auth-canary"})
	var output bytes.Buffer
	if err := WriteJSON(&output, run, redactor); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"password", "token-canary", "auth-canary"} {
		if strings.Contains(output.String(), secret) {
			t.Errorf("JSON leaked %q:\n%s", secret, output.String())
		}
	}
}

func testRun() *observe.Run {
	phases := map[observe.Phase]*observe.Observation{}
	var offset int64
	for _, phase := range observe.PhaseOrder {
		if phase == observe.PhaseProxyConnect {
			phases[phase] = observe.Unavailable("obs_proxy", phase, "no_proxy")
			continue
		}
		start := offset
		phases[phase] = observe.Measured("obs_"+string(phase), phase, start, start+5_000_000)
		offset += 5_000_000
	}
	phases[observe.PhaseTotal] = observe.Measured("obs_total", observe.PhaseTotal, 0, offset)
	hop := observe.Hop{ID: "hop_1", URL: "https://example.test/path", RetryIndex: 0, ConnectionID: "conn_1", DNS: &observe.DNSResult{Path: "system", Server: "system", Queries: []observe.DNSQuery{{ID: "dns_1", Type: "A", Server: "system", StartNS: 1, DurationNS: i64(5), Rcode: strp("NOERROR"), Answers: []string{"192.0.2.10"}, Outcome: "answered"}}, CNAMEChain: []string{}, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}, ConnectAttempts: []observe.ConnectAttempt{{ID: "connect_1", Address: netip.MustParseAddrPort("192.0.2.10:443"), Family: "ipv4", StartNS: 10, EndNS: 20, Outcome: observe.ConnectConnected, LocalAddr: "192.0.2.2:40000"}}, TLS: &observe.TLSInfo{Version: "1.3", Cipher: "TLS_AES_128_GCM_SHA256", ALPN: "h2", ServerName: "example.test", Verified: true, Insecure: false, Chain: []observe.CertSummary{{Subject: "CN=example.test", Issuer: "CN=Test CA", SANs: []string{"example.test"}, NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), SHA256: "abcdef"}}, DaysRemaining: iP(20), Revocation: "unknown"}, HTTP: &observe.HTTPInfo{Protocol: "HTTP/2.0", Status: 200, StatusText: "200 OK", ResponseBytes: 42, Headers: map[string]string{"Content-Type": "text/plain", "Server": "fixture"}}, Phases: phases}
	return &observe.Run{SchemaVersion: "1", Tool: observe.ToolInfo{Name: "lagtrace", Version: "1.0.0", Commit: "abc123", Go: "go1.23.4"}, ID: "run_1", StartedAt: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC), DurationNS: offset, Target: "https://example.test/path", Method: "GET", Status: "ok", Vantage: observe.Vantage{OS: "linux", Arch: "amd64", HostnameHash: "hosthash"}, Samples: []observe.Sample{{Index: 1, Status: "ok", Hops: []observe.Hop{hop}}}, Aggregates: map[observe.Phase]observe.Aggregate{}, Findings: []observe.Finding{}}
}

func i64(n int64) *int64    { return &n }
func iP(n int) *int         { return &n }
func strp(s string) *string { return &s }
