package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

type compareDoc struct {
	Kind      string
	Baseline  struct{ Source string }
	Candidate struct{ Source string }
	Rows      []struct{ ID, State string }
	Findings  []struct {
		RuleID   string `json:"rule_id"`
		Severity string
	}
}

func runCompare(t *testing.T, args ...string) (int, compareDoc, string) {
	t.Helper()
	cmd := binaryCommand(append([]string{"compare", "--format", "json"}, args...)...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	output, _ := cmd.Output()
	var doc compareDoc
	if cmd.ProcessState.ExitCode() != 2 {
		if err := json.Unmarshal(output, &doc); err != nil {
			t.Fatalf("invalid JSON: %v\n%s\n%s", err, output, stderr.String())
		}
	}
	return cmd.ProcessState.ExitCode(), doc, stderr.String()
}

func hasRule(doc compareDoc, rule string) bool {
	for _, f := range doc.Findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestCompareFileVsLive(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 10}, testfix.PlainHTTP)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if output, err := binaryCommand("diagnose", "--samples", "3", "--format", "json", "-o", path, server.URL()).CombinedOutput(); err != nil {
		t.Fatalf("diagnose: %v\n%s", err, output)
	}
	code, doc, stderr := runCompare(t, "--baseline", path, "--candidate", server.URL())
	if code != 0 || doc.Kind != "compare" || doc.Baseline.Source != "file" || doc.Candidate.Source != "live" {
		t.Fatalf("exit %d %+v\n%s", code, doc, stderr)
	}
	for _, row := range doc.Rows {
		if row.ID == "env.dns_servers" && row.State != "same" {
			t.Errorf("same machine, env row %+v", row)
		}
	}
}

func TestCompareFailedCandidate(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 10}, testfix.PlainHTTP)
	dead := "http://" + testfix.BlackholeAddr(t).String() + "/"
	code, doc, stderr := runCompare(t, "--baseline", server.URL(), "--candidate", dead, "--samples", "1", "--connect-timeout", "300ms")
	if code != 1 || !hasRule(doc, "compare.outcome_differs") {
		t.Fatalf("exit %d %+v\n%s", code, doc.Findings, stderr)
	}
}

func TestCompareRejectsDNSReport(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.example.test": {A: []string{"192.0.2.1"}}})
	output, _ := binaryCommand("dns", "--resolver", server.Addr(), "--format", "json", "www.example.test").Output()
	path := filepath.Join(t.TempDir(), "dns.json")
	if err := os.WriteFile(path, output, 0600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCompare(t, "--baseline", path, "--candidate", path)
	if code != 2 || !strings.Contains(stderr, "this is a lagtrace dns report") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
}
