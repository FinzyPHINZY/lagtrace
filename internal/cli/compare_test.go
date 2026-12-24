package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func compareTest(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	setDefaultFlagEnv(t)
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(key, "")
	}
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(append([]string{"compare"}, args...))
	code := execute(cmd)
	return code, out.String(), errOut.String()
}

func TestClassifySide(t *testing.T) {
	for value, live := range map[string]bool{"HTTPS://x.test": true, "http://x.test/": true, "./https.json": false, "-": false, "report.json": false} {
		if classifySide(value) != live {
			t.Errorf("%q: want live=%v", value, live)
		}
	}
}

func savedReport(t *testing.T) string {
	t.Helper()
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	path := filepath.Join(t.TempDir(), "report.json")
	if code, _, stderr := diagnoseTest(t, "--format", "json", "-o", path, server.URL()); code != 0 {
		t.Fatalf("diagnose: %d %s", code, stderr)
	}
	return path
}

func TestCompareFlagErrors(t *testing.T) {
	path := savedReport(t)
	dnsReport := filepath.Join(t.TempDir(), "dns.json")
	if err := os.WriteFile(dnsReport, []byte(`{"kind":"dns","schema_version":"1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--baseline", path}, "--baseline and --candidate are required"},
		{[]string{"--baseline", "-", "--candidate", "-"}, "only one side can read from stdin"},
		{[]string{"--baseline", path, "--candidate", path, "--samples", "5"}, "--samples applies only to live targets"},
		{[]string{"--baseline", path, "--candidate", filepath.Join(t.TempDir(), "missing.json")}, "candidate: cannot read"},
		{[]string{"--baseline", dnsReport, "--candidate", path}, "baseline: this is a lagtrace dns report"},
		{[]string{"--baseline", path, "--candidate", "https://x.test/", "--ipv4", "--ipv6"}, "candidate: --ipv4 and --ipv6 conflict"},
		{[]string{"--baseline", path, "--candidate", "ftp://x.test/"}, "candidate:"},
	} {
		code, _, stderr := compareTest(t, "", tc.args...)
		if code != 2 || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: code=%d stderr=%q, want 2 and %q", tc.args, code, stderr, tc.want)
		}
	}
}

func TestCompareSameFile(t *testing.T) {
	path := savedReport(t)
	code, out, stderr := compareTest(t, "", "--baseline", path, "--candidate", path, "--format", "json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s\n%s", code, stderr, out)
	}
	var doc struct {
		Kind     string
		Baseline struct{ Source, Location string }
		Findings []any
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Kind != "compare" || doc.Baseline.Source != "file" || doc.Baseline.Location != path || len(doc.Findings) != 0 {
		t.Fatalf("doc %+v err %v", doc, err)
	}
}

func TestCompareStdin(t *testing.T) {
	path := savedReport(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	code, out, stderr := compareTest(t, string(data), "--baseline", "-", "--candidate", path)
	if code != 0 || !strings.Contains(out, "baseline   stdin (file)") {
		t.Fatalf("code=%d stderr=%s\n%s", code, stderr, out)
	}
}

func TestCompareLiveSlowerCandidate(t *testing.T) {
	fast := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	slow := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, HeaderDelay: 300_000_000}, testfix.PlainHTTP)
	code, out, stderr := compareTest(t, "", "--baseline", fast.URL(), "--candidate", slow.URL(), "--format", "json")
	if code != 1 {
		t.Fatalf("code=%d stderr=%s\n%s", code, stderr, out)
	}
	var doc struct {
		Candidate struct{ Source string }
		Findings  []struct {
			RuleID   string `json:"rule_id"`
			Evidence []string
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range doc.Findings {
		if f.RuleID == "compare.phase_slower" && len(f.Evidence) == 1 && f.Evidence[0] == "timing.ttfb_wait" {
			found = true
		}
	}
	if !found || doc.Candidate.Source != "live" {
		t.Fatalf("findings %+v", doc.Findings)
	}
}
