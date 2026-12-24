package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func testComparison(t *testing.T, changed bool) *observe.Comparison {
	t.Helper()
	var side bytes.Buffer
	if err := WriteJSON(&side, testRun(), nil); err != nil {
		t.Fatal(err)
	}
	c := &observe.Comparison{Kind: "compare", SchemaVersion: "1", Tool: observe.ToolInfo{Name: "lagtrace", Version: "1.3.0", Commit: "abc123", Go: "go1.23.4"},
		Baseline:  observe.CompareSide{Source: "file", Location: "laptop.json", Report: json.RawMessage(bytes.TrimSpace(side.Bytes()))},
		Candidate: observe.CompareSide{Source: "live", Location: "https://example.test/path", Report: json.RawMessage(bytes.TrimSpace(side.Bytes()))},
		Findings:  []observe.Finding{},
	}
	same := func(id, area, field string, v any) observe.CompareRow {
		return observe.CompareRow{ID: id, Area: area, Field: field, Baseline: v, Candidate: v, State: "same"}
	}
	c.Rows = []observe.CompareRow{
		same("run.target", "run", "target", "https://example.test/path"),
		same("run.status", "run", "status", "ok"),
		same("tls.version", "tls", "version", []string{"1.3"}),
	}
	c.Timing = []observe.CompareTiming{
		{Phase: observe.PhaseDNS, BaselineMedianNS: i64(12_000_000), CandidateMedianNS: i64(13_000_000), DeltaNS: i64(1_000_000), Confidence: "high"},
		{Phase: observe.PhaseTTFBWait, BaselineMedianNS: i64(80_000_000), CandidateMedianNS: i64(80_000_000), DeltaNS: i64(0), Confidence: "high"},
		{Phase: observe.PhaseTotal, BaselineMedianNS: i64(100_000_000), CandidateMedianNS: i64(101_000_000), DeltaNS: i64(1_000_000), Confidence: "high"},
	}
	for i := range c.Timing {
		c.Timing[i].Ratio = new(float64)
		*c.Timing[i].Ratio = float64(*c.Timing[i].CandidateMedianNS) / float64(*c.Timing[i].BaselineMedianNS)
		c.Timing[i].BaselineMinNS, c.Timing[i].BaselineMaxNS = c.Timing[i].BaselineMedianNS, c.Timing[i].BaselineMedianNS
		c.Timing[i].CandidateMinNS, c.Timing[i].CandidateMaxNS = c.Timing[i].CandidateMedianNS, c.Timing[i].CandidateMedianNS
	}
	if !changed {
		return c
	}
	c.Rows = append(c.Rows,
		observe.CompareRow{ID: "env.dns_servers", Area: "env", Field: "dns_servers", Baseline: []string{"10.0.0.2:53"}, Candidate: []string{"127.0.0.11:53"}, State: "changed"},
		observe.CompareRow{ID: "env.proxy_env", Area: "env", Field: "proxy_env", Baseline: nil, Candidate: []string{"HTTPS_PROXY=http://proxy:3128"}, State: "not_recorded"},
		observe.CompareRow{ID: "dns.addrs", Area: "dns", Field: "addrs", Baseline: []string{"192.0.2.10"}, Candidate: []string{"172.18.0.5"}, State: "changed"},
		observe.CompareRow{ID: "http.status", Area: "http", Field: "status", Baseline: []string{"200"}, Candidate: []string{}, State: "changed"},
	)
	ttfb := &c.Timing[1]
	ttfb.CandidateMedianNS, ttfb.CandidateMinNS, ttfb.CandidateMaxNS, ttfb.DeltaNS = i64(900_000_000), i64(890_000_000), i64(910_000_000), i64(820_000_000)
	ratio := 11.25
	ttfb.Ratio, ttfb.Notable = &ratio, true
	c.Timing = append(c.Timing, observe.CompareTiming{Phase: observe.PhaseBodyDownload, BaselineMedianNS: i64(5_000_000), Confidence: "not_measured"})
	c.Findings = []observe.Finding{
		{ID: "fnd_1", RuleID: "compare.phase_slower", RuleVersion: 1, Severity: "warning", Confidence: "high", Summary: "Wait (first byte) changed from 80 ms to 900 ms", Explanation: "DNS, TCP and TLS did not change notably.", Evidence: []string{"timing.ttfb_wait"}, Limitations: []string{}, Next: []string{}},
		{ID: "fnd_2", RuleID: "compare.environment_differs", RuleVersion: 1, Severity: "info", Confidence: "high", Summary: "The machines are set up differently: dns servers", Evidence: []string{"env.dns_servers"}, Limitations: []string{}, Next: []string{}},
	}
	return c
}

func compareGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestCompareGoldens(t *testing.T) {
	for _, tc := range []struct {
		golden  string
		changed bool
		render  func(*bytes.Buffer, *observe.Comparison) error
	}{
		{"compare_same.human.golden", false, func(b *bytes.Buffer, c *observe.Comparison) error { return WriteCompareHuman(b, c, HumanOptions{}) }},
		{"compare_changed.human.golden", true, func(b *bytes.Buffer, c *observe.Comparison) error { return WriteCompareHuman(b, c, HumanOptions{}) }},
		{"compare_verbose.human.golden", true, func(b *bytes.Buffer, c *observe.Comparison) error {
			return WriteCompareHuman(b, c, HumanOptions{Verbose: true})
		}},
		{"compare_quiet.human.golden", true, func(b *bytes.Buffer, c *observe.Comparison) error {
			return WriteCompareHuman(b, c, HumanOptions{Quiet: true})
		}},
		{"compare_changed.styled.golden", true, func(b *bytes.Buffer, c *observe.Comparison) error {
			return WriteCompareStyled(b, c, StyledOptions{Color: true, Width: 100})
		}},
		{"compare_changed.json.golden", true, func(b *bytes.Buffer, c *observe.Comparison) error { return WriteCompareJSON(b, c) }},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			var b bytes.Buffer
			if err := tc.render(&b, testComparison(t, tc.changed)); err != nil {
				t.Fatal(err)
			}
			compareGolden(t, tc.golden, b.Bytes())
		})
	}
}

func compileSchemas(t *testing.T, main string) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	for _, name := range []string{"v1.json", main} {
		contents, err := os.ReadFile(filepath.Join("..", "..", "api", "schema", name))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(contents))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiler.AddResource("https://github.com/FinzyPHINZY/lagtrace/api/schema/"+name, doc); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := compiler.Compile("https://github.com/FinzyPHINZY/lagtrace/api/schema/" + main)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestCompareJSONValidates(t *testing.T) {
	schema := compileSchemas(t, "compare-v1.json")
	for _, changed := range []bool{false, true} {
		var b bytes.Buffer
		if err := WriteCompareJSON(&b, testComparison(t, changed)); err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(doc); err != nil {
			t.Fatalf("schema: %v\n%s", err, b.String())
		}
	}
}

func TestCompareOutputRedactsProxy(t *testing.T) {
	c := testComparison(t, true)
	c.Rows = append(c.Rows, observe.CompareRow{ID: "http.proxy", Area: "http", Field: "proxy", Baseline: []string{"none"}, Candidate: []string{"http://user:hunter2@proxy:3128/?token=abc"}, State: "changed"})
	var h, s, j bytes.Buffer
	if err := WriteCompareHuman(&h, c, HumanOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if err := WriteCompareStyled(&s, c, StyledOptions{Verbose: true, Width: 100}); err != nil {
		t.Fatal(err)
	}
	if err := WriteCompareJSON(&j, c); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"human": h.String(), "styled": s.String(), "json": j.String()} {
		if strings.Contains(out, "hunter2") || strings.Contains(out, "token=abc") {
			t.Errorf("%s leaks credentials", name)
		}
	}
	if c.Rows[len(c.Rows)-1].Candidate.([]string)[0] != "http://user:hunter2@proxy:3128/?token=abc" {
		t.Error("rendering must not modify the comparison")
	}
}
